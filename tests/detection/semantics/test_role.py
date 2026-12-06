#!/usr/bin/env python3
"""test_role.py - role 08's task files against lab trees, with one ansible-playbook.

LAB ONLY (tests/detection/semantics/run.sh). No root, nothing installed,
never the real Telegram. lab.yml runs role 08 as site.yml wires it (the
variable checks, the read-only preflight, the run plan, the layer 08
include) with every path of the role pointed into a lab tree:

  PAM         a tree built by a pinned release's own pam-auth-update
              (test_pam.Tree); the role's trial helper and the real
              pam-auth-update run on it
  systemd     stubs/systemctl. `start auto-sec-alert.service` starts the
              REAL sender (auto-sec-detect --root <lab> send) in the
              background; no journal reader runs
  Telegram    tests/detection/fake_telegram.py on 127.0.0.1, through the
              role's CI-only switch (autosec_ci_detect_api)
  the undo    a private copy of the REAL guard script (role 02), its paths
              block pointing into the lab, with stubs that start no timer;
              stubs/roles/02-ssh-hardening stands in for role 02's task
              file, which needs root
  the login   stubs/su: on a real server root's `su`, which PAM answers
  test        with the login hook; here it writes that event file
  break-in    the watcher needs root (the kernel's notifications), so it
  alerts      never runs here. stubs/probe.sh answers the kernel probe;
              the systemctl stub "starts" the unit and touches its
              heartbeat; the REAL auto-sec-breakin answers `status` and
              `learned` from the lab tree (--root), and the real sender
              watches that heartbeat. What the watcher itself does is
              tested in test_breakin.py and, with a kernel, in the live
              suite
  the         `start auto-sec-buttons.service` starts the REAL listener
  buttons     (auto-sec-detect --root <lab> listen) in the background. It
              asks the fake Telegram, and a test hands it presses there.
              stubs/fail2ban-client answers "is the jail sshd active?".
              The acting program (auto-sec-act) is installed and never
              started: nothing plays auto-sec-act.path here, and what the
              program does needs root. It is tested in test_buttons.py
              with stand-ins, and for real in the live suite

Usage: test_role.py --ansible PLAYBOOK --x DIR --work DIR
  --x     the unpacked pinned packages (<x>/<set>/<package>/{root,control})
Prints one PASS or FAIL line per check; exit 1 when one fails.
"""
import argparse
import configparser
import grp
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
STUBS = os.path.join(HERE, "stubs")
FAKE = os.path.join(REPO, "tests", "detection", "fake_telegram.py")
GUARD = os.path.join(REPO, "roles", "02-ssh-hardening", "files", "auto-sec-ssh-guard")
FIXTURES = os.path.join(HERE, "fixtures", "journal-lines.txt")
TOKEN = "12345678:TEST-TOKEN-ONLY-for-the-fake-sink"
QUIET_FP = "SHA256:91kTeUIf2aJCD8UWjmPB35/8mOW3iviwpjZ8Yz+JXR8"
NOTHING = "Nothing has been changed."
sys.dont_write_bytecode = True


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


pam = load("auto_sec_test_pam", os.path.join(HERE, "test_pam.py"))
detect = load("auto_sec_detect_for_role", os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-detect"))
breakin = load("auto_sec_breakin_for_role", os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-breakin"))
act = load("auto_sec_act_for_role", os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-act"))
check, eq, info = pam.check, pam.eq, pam.info
LINE, SHOWN, NAME = pam.LINE, pam.SHOWN, pam.NAME
WHO = "role"


def norm(text):
    """Ansible's output with its quoting and line breaks taken out."""
    return re.sub(r"\s+", " ", text.replace('\\"', '"').replace("\\n", " "))


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def snap(root, skip=()):
    """Everything under root: path -> (kind, mode, link target or sha256)."""
    out = {}
    for d, dirs, names in os.walk(root):
        for n in dirs + names:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root)
            if any(rel == s or rel.startswith(s + "/") for s in skip):
                continue
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", 0, os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), "")
            else:
                out[rel] = ("file", stat.S_IMODE(st.st_mode), sha(p))
    return out


def diff(a, b):
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))


class Sink:
    """The fake Telegram on 127.0.0.1."""

    def __init__(self, work):
        self.dir = os.path.join(work, "sink")
        os.makedirs(self.dir)
        self.proc = subprocess.Popen([sys.executable, "-I", FAKE, "--dir", self.dir, "--port", "0"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.monotonic() + 15
        port = ""
        while time.monotonic() < end and not port:
            try:
                port = read(os.path.join(self.dir, "port")).strip()
            except OSError:
                time.sleep(0.1)
        if not port.isdigit():
            raise SystemExit("the fake Telegram did not start")
        self.api = "http://127.0.0.1:" + port
        self.seen = 0

    def all(self):
        try:
            return [json.loads(ln) for ln in read(os.path.join(self.dir, "messages")).split("\n") if ln.strip()]
        except OSError:
            return []

    def new(self, wait=0.0, want=1):
        """The texts that came in since the last call (waits up to `wait` s for `want` of them)."""
        end = time.monotonic() + wait
        msgs = self.all()
        while len(msgs) - self.seen < want and time.monotonic() < end:
            time.sleep(0.2)
            msgs = self.all()
        out = [m["text"] for m in msgs[self.seen:]]
        self.seen = len(msgs)
        return out

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class Result:
    def __init__(self, rc, log, out, after):
        self.rc, self.log, self.out, self.after = rc, log, out, after
        self.n = norm(log)

    def has(self, text):
        return norm(text) in self.n

    def plan_id(self):
        m = re.search(r"Plan id: ([0-9a-f]{12})", self.log)
        return m.group(1) if m else ""


class Ctx:
    def __init__(self, a):
        self.ansible = a.ansible
        self.x = a.x
        self.work = a.work
        self.sink = Sink(a.work)
        self.labs = []
        self.logs = []
        self.templates = {}
        self.user = pwd.getpwuid(os.getuid()).pw_name
        self.group = grp.getgrgid(os.getgid()).gr_name

    def template(self, name):
        """A pristine lab root for one release, built once and copied for every lab."""
        if name in self.templates:
            return self.templates[name]
        t = pam.Tree(self.x, self.work, name, "template")
        shutil.copy(os.path.join(t.pkg, "root", "usr", "share", "pam-configs", "unix"), t.path("usr/share/pam-configs/unix"))
        pam.write(t.path("usr/share/pam-configs/systemd"), pam.SYSTEMD_PROFILE)
        pam.write(t.path("usr/share/pam-configs/capability"), pam.CAP_PROFILE)
        p = t.pau("--package", "--force")
        if p.returncode != 0 or not os.path.exists(t.path("etc/pam.d/common-session")):
            raise SystemExit("%s: cannot build the lab's PAM tree: %s" % (name, p.stderr[-300:]))
        # what every Debian and Ubuntu server has anyway
        for d in ("usr/local/sbin", "etc/systemd/system/multi-user.target.wants", "etc/systemd/system/timers.target.wants", "stub",
                  "usr/bin", "usr/lib/x86_64-linux-gnu/security", "var/spool"):
            os.makedirs(t.path(d))
        os.makedirs(t.path("run/auto-sec"), mode=0o700)
        for s in ("systemctl", "su", "probe.sh", "fail2ban-client"):
            shutil.copy(os.path.join(STUBS, s), t.path("stub/" + s))
            os.chmod(t.path("stub/" + s), 0o755)
        os.symlink("/usr/bin/timeout", t.path("usr/bin/timeout"))
        pam.write(t.path("usr/lib/x86_64-linux-gnu/security/pam_exec.so"), "")
        self.templates[name] = t
        return t

    def close(self):
        for lab in self.labs:
            lab.stop()
        self.sink.close()


class Lab:
    """One lab root, its systemd stub state and its copy of the undo guard."""

    def __init__(self, ctx, name, release="noble", src=None):
        self.ctx = ctx
        self.tree = pam.Tree(ctx.x, ctx.work, release, name, src.tree if src else ctx.template(release))
        self.root = self.tree.root
        self.base = self.tree.base
        self.sd = os.path.join(self.base, "sd")
        os.makedirs(self.sd)
        self.n = 0
        self.kept = False       # True: a later group goes on with this lab, so its sender runs on (see main)
        ctx.labs.append(self)
        # the real guard, its paths block pointing into this lab
        gbin = os.path.join(self.base, "guard-bin")
        os.makedirs(gbin)
        for s in ("sshd", "systemctl", "systemd-run", "fail2ban-client", "logger", "ufw"):
            pam.write(os.path.join(gbin, s), "#!/bin/sh\necho \"%s $*\" >> '%s/guard.calls'\nexit 0\n" % (s, self.base), 0o755)
        out, skip, marks = [], False, 0
        for ln in read(GUARD).split("\n"):
            if ln == "# --- paths (tests rewrite this block) ---":
                marks += 1
                skip = True
                out += [ln, "readonly STATE_DIR=%s/var/lib/auto-sec/ssh-guard" % self.root] + [
                    "readonly %s=%s/%s" % (var, gbin, s) for var, s in (
                        ("SSHD", "sshd"), ("SYSTEMCTL", "systemctl"), ("SYSTEMD_RUN", "systemd-run"),
                        ("F2B", "fail2ban-client"), ("LOGGER", "logger"), ("UFW", "ufw"))]
                continue
            if ln == "# --- end paths ---":
                marks += 1
                skip = False
            if not skip:
                out.append(ln)
        if marks != 2:
            raise SystemExit("the guard script has no paths block to rewrite")
        self.guard = self.path("usr/local/sbin/auto-sec-ssh-guard")
        pam.write(self.guard, "\n".join(out), 0o700)

    def path(self, rel):
        return os.path.join(self.root, rel)

    def vars(self):
        L = self.root
        return {
            "autosec_server": "existing",
            "lab_local_mode": True,
            "_det_bin": L + "/usr/local/sbin/auto-sec-detect",
            "_det_hook": L + "/usr/local/sbin/auto-sec-login-hook",
            "_det_conf_dir": L + "/etc/auto-sec",
            "_det_conf": L + "/etc/auto-sec/detect.conf",
            "_det_spool": L + "/var/spool/auto-sec",
            "_det_queue": L + "/var/spool/auto-sec/events",
            "_det_state": L + "/var/lib/auto-sec/detect",
            "_det_unit_dir": L + "/etc/systemd/system",
            "_det_profile": L + "/usr/share/pam-configs/" + NAME,
            "_det_pam_before": L + "/var/lib/auto-sec/detect/pam-before.json",
            "_det_planned": L + "/run/auto-sec/detect-planned",
            "_det_guard_bin": self.guard,
            "_ssh_guard_bin": self.guard,
            "_det_guard_pending": L + "/var/lib/auto-sec/ssh-guard/pending",
            "_det_run_dir": L + "/run/auto-sec",
            "_det_sim_dir": L + "/run/auto-sec/det-sim",
            "_det_file_owner": self.ctx.user,
            "_det_file_group": self.ctx.group,
            "_det_pam_tool": self.tree.tool,
            "_det_pam_lab_args": ["--sysroot", L],
            "_det_pam_real_args": ["--root", L],
            "_det_pam_real_env": {"DEBCONF_SYSTEMRC": self.tree.dbconf, "DEBCONF_NOWARNINGS": "yes",
                                  "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent"},
            "_det_pam_root": L,
            "_det_su_argv": [L + "/stub/su"],
            "_det_systemctl": L + "/stub/systemctl",
            "_det_webmin_conf": L + "/etc/webmin/miniserv.conf",
            "_det_elsewhere_dirs": [L + "/lib/systemd/system", L + "/usr/lib/systemd/system", L + "/run/systemd/system"],
            "_det_cmd": ["/usr/bin/python3", "-I", L + "/usr/local/sbin/auto-sec-detect", "--root", L],
            # break-in alerts (the settings file and the login markers follow _det_conf_dir and _det_state)
            "_det_breakin_bin": L + "/usr/local/sbin/auto-sec-breakin",
            "_det_breakin_state": L + "/var/lib/auto-sec/breakin",
            "_det_breakin_cmd": ["/usr/bin/python3", "-I", L + "/usr/local/sbin/auto-sec-breakin", "--root", L],
            "_det_breakin_probe": [L + "/stub/probe.sh"],
            # the buttons (the orders, the listener's folder and the records follow _det_spool and _det_state)
            "_det_act_bin": L + "/usr/local/sbin/auto-sec-act",
            "_det_act_state": L + "/var/lib/auto-sec/act",
            "_det_f2b_client": L + "/stub/fail2ban-client",
        }

    def env(self, ci=True, extra=None):
        e = dict(os.environ)
        e.update({
            "PATH": self.path("stub") + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
            "LAB_ROOT": self.root, "LAB_SD": self.sd, "LAB_BEATS": self.path("var/lib/auto-sec/detect"),
            "LAB_SENDER": "/usr/bin/python3 -I %s --root %s send" % (self.path("usr/local/sbin/auto-sec-detect"), self.root),
            "LAB_LISTENER": "/usr/bin/python3 -I %s --root %s listen" % (self.path("usr/local/sbin/auto-sec-detect"), self.root),
            "ANSIBLE_ROLES_PATH": os.path.join(STUBS, "roles") + ":" + os.path.join(REPO, "roles"),
            "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCALHOST_WARNING": "False", "ANSIBLE_INVENTORY_UNPARSED_WARNING": "False",
            "ANSIBLE_RETRY_FILES_ENABLED": "False", "ANSIBLE_FORCE_COLOR": "0", "LC_ALL": "C.UTF-8",
        })
        for k in ("GITHUB_ACTIONS", "AUTOSEC_CI_DETECT", "AUTOSEC_CI_INJECT_FAILURE", "LAB_SU_RC", "LAB_ON_SHOW",
                  "LAB_PROBE", "LAB_BREAKIN_DOWN", "LAB_LISTENER_DOWN", "LAB_F2B"):
            e.pop(k, None)
        if ci:
            e["GITHUB_ACTIONS"] = "true"
            e["AUTOSEC_CI_DETECT"] = "fake-telegram"
        e.update(extra or {})
        return e

    def play(self, extra=None, args=(), ci=True, env=None, drop=()):
        """One ansible-playbook run of lab.yml against this lab. `drop`: lab values that are
        left out, so that the role's own default counts."""
        self.n += 1
        v = self.vars()
        v.update(extra or {})
        for k in drop:
            v.pop(k, None)
        out = os.path.join(self.base, "run%d.json" % self.n)
        v["lab_out"] = out
        vpath = os.path.join(self.base, "run%d.vars.json" % self.n)
        with open(vpath, "w", encoding="utf-8") as fh:
            json.dump(v, fh)
        p = subprocess.run([self.ctx.ansible, "-i", "localhost,", os.path.join(HERE, "lab.yml"), "-e", "@" + vpath] + list(args),
                           cwd=HERE, env=self.env(ci, env), capture_output=True, text=True, timeout=900, check=False)
        log = p.stdout + "\n" + p.stderr
        with open(os.path.join(self.base, "run%d.log" % self.n), "w", encoding="utf-8") as fh:
            fh.write(log)
        self.ctx.logs.append(log)

        def js(path):
            try:
                return json.loads(read(path))
            except (OSError, ValueError):
                return None
        return Result(p.returncode, log, js(out), js(out + ".after"))

    def calls(self):
        """The systemctl calls since the last look, without the read-only ones."""
        path = os.path.join(self.sd, "calls")
        try:
            lines = read(path).split("\n")
        except OSError:
            lines = []
        open(path, "w").close()
        return [ln for ln in lines if ln and ln.split()[0] not in ("show", "is-active", "list-units", "is-system-running")]

    def guard_calls(self):
        path = os.path.join(self.base, "guard.calls")
        try:
            lines = [ln for ln in read(path).split("\n") if ln]
        except OSError:
            lines = []
        open(path, "w").close()
        return lines

    def detect(self, *args):
        return subprocess.run(["/usr/bin/python3", "-I", self.path("usr/local/sbin/auto-sec-detect"), "--root", self.root] + list(args),
                              env=self.env(), capture_output=True, text=True, timeout=120, check=False)

    def status(self):
        try:
            return json.loads(self.detect("status", "--json").stdout)
        except ValueError:
            return {}

    def breakin(self, *args):
        """The installed auto-sec-breakin, against this lab."""
        return subprocess.run(["/usr/bin/python3", "-I", self.path("usr/local/sbin/auto-sec-breakin"), "--root", self.root] + list(args),
                              env=self.env(), capture_output=True, text=True, timeout=120, check=False)

    def bk_status(self):
        try:
            return json.loads(self.breakin("status", "--json").stdout)
        except ValueError:
            return {}

    def probes(self):
        """How often the kernel probe was asked since the last look."""
        path = os.path.join(self.sd, "probe.calls")
        try:
            n = len([ln for ln in read(path).split("\n") if ln])
        except OSError:
            n = 0
        open(path, "w").close()
        return n

    def marks(self):
        """The units that were started, started again or stopped since the last look, and how old
        the mark of a running auto_sec run was at that moment: [(verb, unit, seconds or None)]."""
        path = os.path.join(self.sd, "marks")
        try:
            rows = [ln.split() for ln in read(path).split("\n") if ln]
        except OSError:
            rows = []
        open(path, "w").close()
        return [(verb, unit, None if age == "none" else int(age)) for verb, unit, age in rows]

    def conf(self, name, section):
        """A settings file of the lab, as its program reads it: key -> value."""
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(self.path("etc/auto-sec/" + name))
        return dict(cp.items(section)) if cp.has_section(section) else {}

    def pam_files(self):
        return {rel: pam.sha(self.path(rel)) for rel in pam.TREE_FILES + ["usr/share/pam-configs/" + NAME]}

    def session(self):
        return read(self.path("etc/pam.d/common-session")).split("\n")

    def sender_pid(self):
        try:
            return int(read(os.path.join(self.sd, "sender.pid")).strip())
        except (OSError, ValueError):
            return 0

    def listener_pid(self):
        """The process id of the lab's listener of the buttons, when one runs."""
        try:
            pid = int(read(os.path.join(self.sd, "listener.pid")).strip())
        except (OSError, ValueError):
            return 0
        return pid if os.path.isdir("/proc/%d" % pid) else 0

    def f2b_calls(self):
        """What fail2ban-client was asked since the last look."""
        path = os.path.join(self.sd, "f2b.calls")
        try:
            lines = [ln for ln in read(path).split("\n") if ln]
        except OSError:
            lines = []
        open(path, "w").close()
        return lines

    def stop(self):
        """End the lab's sender and its listener of the buttons, if they run."""
        for name, pid in (("sender", self.sender_pid()), ("listener", self.listener_pid())):
            if pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
            try:
                os.remove(os.path.join(self.sd, name + ".pid"))     # later this number can be another process's
            except OSError:
                pass

    def event(self, rec):
        """A journal record, written to the lab's queue the way the journal reader writes it."""
        detect.ROOT = self.root
        try:
            return detect.write_event("j", detect.journal_record(rec))
        finally:
            detect.ROOT = ""


def run_out(lab):
    """Let the mark of the last auto_sec run be past (20 s after the run, on a real server).

    While it counts, stop messages and the checker are quiet.
    """
    mark = lab.path("run/auto-sec/detect-planned")
    if os.path.exists(mark):
        old = time.time() - 1000
        os.utime(mark, (old, old))


def timer(ctx, lab, where):
    """The checker's timer, which the lab does not have.

    On a server auto-sec-check.timer runs the checker every 5 minutes. A sender whose checker has
    not run for 20 minutes (or not at all in the sender's first 10) says so in the chat. A lab that
    a later group goes on with lives longer than that, so here the real checker runs once, as the
    timer would. All is well in the lab at that moment: the checker has nothing to say.
    """
    run_out(lab)
    c = lab.detect("check")
    eq(WHO, "(lab) %s: the checker runs as its timer would, and has nothing to say" % where, (c.returncode, ctx.sink.new(wait=1)), (0, []))


def fixture(**want):
    for ln in read(FIXTURES).split("\n"):
        if ln.startswith("{"):
            f = json.loads(ln)
            if all(f["want"].get(k) == v for k, v in want.items()):
                return f["rec"]
    raise SystemExit("no fixture line with %r" % want)


GROUPS = []


def group(fn):
    GROUPS.append(fn)
    return fn


def on(ctx, **more):
    v = {"detection_enabled": True, "telegram_bot_token": TOKEN, "telegram_chat_id": "-100123",
         "autosec_ci": True, "autosec_ci_detect_api": ctx.sink.api,
         "detection_quiet_accounts": ["auditor"],
         "detection_quiet_ssh_keys": [{"fingerprint": QUIET_FP, "label": "auto_sec runs"}]}
    v.update(more)
    return v


UNITS = ["auto-sec-alert.service", "auto-sec-login-watch.service", "auto-sec-alert.path", "auto-sec-alive.timer",
         "auto-sec-check.timer"]
WANTS = {"auto-sec-alert.service": "multi-user.target.wants", "auto-sec-login-watch.service": "multi-user.target.wants",
         "auto-sec-alert.path": "paths.target.wants", "auto-sec-alive.timer": "timers.target.wants",
         "auto-sec-check.timer": "timers.target.wants"}
UNIT_FILES = ["auto-sec-login-watch.service", "auto-sec-alert.service", "auto-sec-alert.path", "auto-sec-alive.timer",
              "auto-sec-alive.service", "auto-sec-check.timer", "auto-sec-check.service", "auto-sec-notify@.service"]


# ---------------------------------------------------------------------- a1
@group
def a1_off(ctx):
    """detection_enabled: false (the default): nothing is read into a plan, nothing changes"""
    lab = Lab(ctx, "a1")
    before = snap(lab.root)
    r = lab.play()
    eq(WHO, "a1 defaults (detection off): the run passes", r.rc, 0)
    check(WHO, "a1 the plan says: off (detection_enabled: false)", r.has("08 detection: off (detection_enabled: false)"), r.n[-600:])
    eq(WHO, "a1 no plan item, nothing to apply", (r.out["plan_08"], r.out["apply"], r.out["do_remove"], r.out["cfg"]), ([], False, False, False))
    eq(WHO, "a1 the report line", r.out["report"], "off (detection_enabled: false): no login alerts from auto_sec on this server")
    eq(WHO, "a1 the lab tree is unchanged", diff(before, snap(lab.root)), [])
    eq(WHO, "a1 systemd was not asked to do anything", lab.calls(), [])
    eq(WHO, "a1 no message was sent", ctx.sink.new(), [])
    r = lab.play({"detection_remove_legacy": True})
    check(WHO, "a1 a setting of a later stage (detection_remove_legacy) only gets a note (N08-7)",
          r.rc == 0 and r.has("[N08-7] INFO: detection_remove_legacy is set, but this release has no such feature yet"), r.n[-400:])
    eq(WHO, "a1 the report's break-in line with the defaults", r.out["bk_report"],
       "off (detection_breakin: false): no break-in alerts from auto_sec on this server")
    eq(WHO, "a1 the kernel probe was not asked, and nothing of the break-in alerts was read", (lab.probes(), r.out["bk_status"], r.out["bk_learned"]),
       (0, {}, []))


# ---------------------------------------------------------------------- a2
@group
def a2_values(ctx):
    """R08-1, R08-2 and the shape of every value: refused before anything is read"""
    lab = Lab(ctx, "a2")
    before = snap(lab.root)
    base = on(ctx)

    def refused(what, extra, text, drop=()):
        v = dict(base)
        v.update(extra)
        for k in drop:
            v.pop(k, None)
        r = lab.play(v)
        check(WHO, "a2 " + what, r.rc != 0 and r.has(text) and r.has(NOTHING) and r.out is None,
              "rc %s: %s" % (r.rc, r.n[-500:]))

    refused("R08-1: on without a bot token", {}, "[R08-1] detection_enabled is true for localhost, but telegram_bot_token is not set",
            drop=("telegram_bot_token",))
    refused("R08-1: the token is still CHANGE_ME", {"telegram_bot_token": "CHANGE_ME"}, "[R08-1]")
    refused("R08-1: on without a chat id", {}, "but telegram_chat_id is not set", drop=("telegram_chat_id",))
    refused("R08-2: detection_remove together with detection_enabled", {"detection_remove": True}, "[R08-2]")
    refused("detection_enabled: maybe", {"detection_enabled": "maybe"}, "must each be true or false")
    refused("root as a quiet account", {"detection_quiet_accounts": ["root"]}, "detection_quiet_accounts must not hold root")
    refused("quiet accounts as one string", {"detection_quiet_accounts": "auditor"}, "detection_quiet_accounts must be a list")
    refused("a quiet account that is not a name", {"detection_quiet_accounts": ["bad name"]}, "item 1 is not an account name")
    refused("a quiet key that is not a fingerprint", {"detection_quiet_ssh_keys": ["SHA256:short"]}, "item 1 is not a fingerprint")
    refused("a quiet key given as the public key itself",
            {"detection_quiet_ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholderPlacehold lab"]},
            "item 1 is not a fingerprint")
    refused("a label with other characters", {"detection_quiet_ssh_keys": [{"fingerprint": QUIET_FP, "label": "x;y"}]},
            "the label may hold")
    refused("a quiet key with an unknown field", {"detection_quiet_ssh_keys": [{"fingerprint": QUIET_FP, "name": "x"}]},
            "has keys other than fingerprint and label")
    refused("the daily time without a leading zero", {"detection_heartbeat_time": "9:00"}, "detection_heartbeat_time must be a quoted time")
    refused("the daily time unquoted in YAML (09:00 is read as 540)", {"detection_heartbeat_time": 540},
            "detection_heartbeat_time must be a quoted time")
    refused("an undo window that is too short", {"detection_revert_seconds": 60}, "detection_revert_seconds must be a whole number from 120 to 1800")
    eq(WHO, "a2 the lab tree is unchanged after all of them", diff(before, snap(lab.root)), [])
    eq(WHO, "a2 no message was sent", ctx.sink.new(), [])


# ---------------------------------------------------------------------- a3
@group
def a3_ci_switches(ctx):
    """The CI-only switches work only in auto_sec's own CI"""
    lab = Lab(ctx, "a3")
    r = lab.play(on(ctx), ci=False)
    check(WHO, "a3 autosec_ci_detect_api outside GitHub Actions: refused", r.rc != 0 and r.has("autosec_ci_detect_api is set. It is a test switch")
          and r.has(NOTHING), r.n[-400:])
    r = lab.play(on(ctx, autosec_ci=False))
    check(WHO, "a3 autosec_ci_detect_api without autosec_ci: true: refused", r.rc != 0 and r.has("autosec_ci_detect_api is set"), r.n[-400:])
    r = lab.play(on(ctx, autosec_ci_detect_api="http://198.51.100.7:8080"))
    check(WHO, "a3 an address that is not this machine: refused", r.rc != 0 and r.has("autosec_ci_detect_api is set"), r.n[-400:])
    r = lab.play(on(ctx, autosec_ci_detect_api="https://api.telegram.org"))
    check(WHO, "a3 the real Telegram address through the test switch: refused", r.rc != 0 and r.has("autosec_ci_detect_api is set"), r.n[-400:])
    r = lab.play(on(ctx, autosec_ci_inject_pam_fail=True))
    check(WHO, "a3 autosec_ci_inject_pam_fail without its own CI variable: refused",
          r.rc != 0 and r.has("autosec_ci_inject_pam_fail is set. It is a test switch"), r.n[-400:])
    eq(WHO, "a3 no message was sent", ctx.sink.new(), [])


# ---------------------------------------------------------------------- a4
@group
def a4_plan(ctx):
    """The plan of a first install with both sensors (plan only)"""
    lab = Lab(ctx, "plan")
    L = lab.root
    before = snap(L)
    r = lab.play(on(ctx), args=["-e", "autosec_plan_only=true"])
    eq(WHO, "a4 plan only: the run passes", r.rc, 0)
    lines = [
        "08 detection: write: folders, root only (0700): %s/etc/auto-sec, %s/var/spool/auto-sec, %s/var/spool/auto-sec/events, "
        "%s/var/lib/auto-sec/detect" % (L, L, L, L),
        "write: %s/usr/local/sbin/auto-sec-detect" % L,
        "write: %s/usr/local/sbin/auto-sec-login-hook" % L,
        "write: %s/etc/auto-sec/detect.conf (0600): the Telegram token and chat id; quiet accounts: auditor; "
        "quiet SSH keys: auto_sec runs (SHA256:91kT...z+JXR8); daily message at 09:00 server time; login hook and journal reader; "
        "break-in alerts: off; buttons: off; TEST MODE: messages go to %s" % (L, ctx.sink.api),
        "write: %s/etc/systemd/system/auto-sec-alive.timer: daily at 09:00 server time" % L,
        "start: auto-sec-alert.service: the sender (start at boot) (start)",
        "start: auto-sec-login-watch.service: the journal reader (start at boot) (start)",
        "start: auto-sec-alert.path: wakes the sender when an event waits (start at boot) (start)",
        "timer: auto-sec-alive.timer: the daily message (start at boot) (start)",
        "timer: auto-sec-check.timer: the checker, every 5 minutes (start at boot) (start)",
        'write: %s/usr/share/pam-configs/auto-sec-login-alert (the PAM profile, "Default: no")' % L,
        "write: /etc/pam.d/common-session: one line added with pam-auth-update --enable: '%s' (it also updates its own records in /var/lib/pam and in debconf's database); put back after 300 s unless a login test works" % SHOWN,
        "write: %s and /etc/systemd/system/auto-sec-ssh-guard-boot.service (the automatic undo)" % lab.guard,
        "network-call: from now on, from the server to api.telegram.org: a message at every login that is not quiet, one a day at 09:00, "
        "and one when detection stops or has a problem",
        "network-call: one test message now, from the server to api.telegram.org",
        "server: 15 files, 0 packages, 5 services (re)started, 0 firewall rules, 2 outside service(s) called",
        "plan only: nothing changes in this run",
    ] + ["write: %s/etc/systemd/system/%s" % (L, u) for u in UNIT_FILES if u != "auto-sec-alive.timer"]
    missing = [ln for ln in lines if not r.has(ln)]
    eq(WHO, "a4 every line of the plan: folders, 11 files, 5 units, the PAM profile and line, the undo, the calls, the totals", missing, [])
    check(WHO, "a4 the note under the plan: tried on a copy with this server's own pam-auth-update",
          r.has("08 pam: tried on a copy with this server's own pam-auth-update: exactly this one line is added; "
                "cron, plain sudo and services do not read this file"), r.n[-900:])
    check(WHO, "a4 local mode is said (N08-8), an empty quiet list is not (N08-5)", r.has("[N08-8] local mode") and not r.has("[N08-5]"))
    eq(WHO, "a4 the report line", r.out["report"], "not installed yet: this run installs it")
    eq(WHO, "a4 what the preflight planned", (r.out["apply"], r.out["plan"]["pam"], r.out["plan"]["test"], r.out["plan"]["fresh"],
                                              r.out["plan"]["reload"], len(r.out["plan"]["write"])), (True, True, True, True, False, 11))
    eq(WHO, "a4 the lab tree is unchanged", diff(before, snap(L)), [])
    eq(WHO, "a4 nothing was started, no message was sent", (lab.calls(), ctx.sink.new()), ([], []))
    pid = r.plan_id()
    check(WHO, "a4 the plan has an id", bool(pid))
    # The same plan without the test switch (plan only: nothing is sent). Its
    # id does not hold the sink's port, so run.sh can compare it between
    # ansible-core versions.
    plain = {k: val for k, val in on(ctx).items() if k not in ("autosec_ci", "autosec_ci_detect_api")}
    rp = lab.play(plain, args=["-e", "autosec_plan_only=true"], ci=False)
    check(WHO, "a4 the plan as an operator gets it (no test switch): the same lines without TEST MODE",
          rp.rc == 0 and not rp.has("TEST MODE") and rp.has("login hook and journal reader") and bool(rp.plan_id())
          and rp.plan_id() != pid and diff(before, snap(L)) == [], (rp.rc, rp.n[-500:]))
    info(WHO, "plan id a4 = %s" % rp.plan_id())
    r2 = lab.play(on(ctx), args=["-e", "autosec_plan_only=true"])
    eq(WHO, "a4 the same plan gives the same id again", r2.plan_id(), pid)
    r3 = lab.play(on(ctx, detection_quiet_accounts=["auditor", "cve-patcher"]), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a4 another quiet list gives another id", r3.plan_id() not in ("", pid), r3.plan_id())
    r4 = lab.play(on(ctx, detection_quiet_accounts=[], detection_quiet_ssh_keys=[]), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a4 an empty quiet list is said (N08-5): also auto_sec's own logins will send a message",
          r4.rc == 0 and r4.has("[N08-5] the quiet list is empty") and r4.has("quiet accounts: none; quiet SSH keys: none"), r4.n[-600:])
    r5 = lab.play(on(ctx), args=["--check"])
    check(WHO, "a4 --check: passes, says what the real run does, changes nothing",
          r5.rc == 0 and r5.has("Check mode: the real run writes") and r5.has("adds its one line to /etc/pam.d/common-session under the automatic undo")
          and diff(before, snap(L)) == [] and lab.calls() == [] and ctx.sink.new() == [], (r5.rc, diff(before, snap(L)), r5.n[-500:]))
    # the web admin panel
    w = Lab(ctx, "plan-webmin")
    pam.write(w.path("etc/webmin/miniserv.conf"), "port=10000\nsyslog=1\npam=webmin\nsecret=do-not-read-me\n")
    r = w.play(on(ctx), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a4 Webmin installed: said (N08-4), and only two words of its settings were read",
          r.rc == 0 and r.has("[N08-4] Webmin is installed: its logins are read from the journal") and "do-not-read-me" not in r.log, r.n[-500:])
    pam.write(w.path("etc/webmin/miniserv.conf"), "port=10000\nsyslog=0\n")
    r = w.play(on(ctx), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a4 Webmin that does not log to syslog: said plainly", r.rc == 0 and r.has("the journal reader does not see its logins"), r.n[-500:])


# ---------------------------------------------------------------------- a5
@group
def a5_refusals(ctx):
    """The preflight's refusals: each one before any change"""
    def refused(what, lab, extra, texts, args=(), env=None):
        before = snap(lab.root)
        r = lab.play(on(ctx, **extra), args=list(args), env=env)
        texts = [texts] if isinstance(texts, str) else texts
        ok = r.rc != 0 and all(r.has(t) for t in texts) and r.has(NOTHING)
        check(WHO, "a5 " + what, ok, "rc %s: %s" % (r.rc, r.n[-700:]))
        eq(WHO, "a5 ... and the lab tree is unchanged", diff(before, snap(lab.root)), [])
        return r

    # R08-P1: hand edits
    lab = Lab(ctx, "r-p1")
    text = read(lab.path("etc/pam.d/common-session"))
    pam.write(lab.path("etc/pam.d/common-session"), text.replace(pam.END_MARK, "session optional pam_lastlog.so\n" + pam.END_MARK, 1))
    refused("R08-P1: hand edits inside pam-auth-update's block: refused, with the way out", lab, {},
            ["[R08-P1] The common PAM files on localhost have hand edits", "auto_sec does not force it and edits no PAM file itself",
             "Set detection_login_hook: false to run the journal reader only"])
    before = snap(lab.root)
    r = lab.play(on(ctx, detection_login_hook=False), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a5 the way out works on that server: journal reader only plans no PAM change (N08-2)",
          r.rc == 0 and r.has("[N08-2] journal reader only (detection_login_hook: false): no PAM file is touched")
          and not r.has("pam-auth-update --enable") and r.out["plan"]["pam"] is False and "hook" not in r.out["plan"]["write"]
          and r.has("server: 11 files, 0 packages, 5 services (re)started"), r.n[-700:])
    eq(WHO, "a5 ... and the lab tree is unchanged", diff(before, snap(lab.root)), [])

    # R08-P2: a profile of another package waits
    lab = Lab(ctx, "r-p2")
    pam.write(lab.path("usr/share/pam-configs/other"), pam.OTHER_PROFILE)
    refused("R08-P2: a PAM profile of another package is not applied yet", lab, {},
            ["[R08-P2] pam-auth-update on localhost would change", "/etc/pam.d/common-session", "even without auto_sec"])

    # R08-P5: a hook line that auto_sec did not write
    lab = Lab(ctx, "r-p5")
    with open(lab.path("etc/pam.d/common-session"), "a", encoding="utf-8") as fh:
        fh.write("session optional pam_exec.so /usr/local/sbin/auto-sec-login-hook\n")
    refused("R08-P5: a line with the hook's name that auto_sec did not write", lab, {},
            ["[R08-P5] A PAM line on localhost names auto_sec's login hook, but not the way auto_sec writes it",
             "common-session: session optional pam_exec.so /usr/local/sbin/auto-sec-login-hook"])

    # R08-P6: a PAM file would hand a user's own variables to the hook, which runs as root
    lab = Lab(ctx, "r-p6")
    pam.write(lab.path("etc/pam.d/sshd"), pam.STOCK_SERVICES["sshd"])
    pam.write(lab.path("etc/pam.d/panel"), "session required pam_env.so user_readenv=1\n@include common-session\n")
    refused("R08-P6: a PAM service reads a user's own environment file before the common session lines", lab, {},
            ["[R08-P6] On localhost, PAM reads a user's own environment file (pam_env.so user_readenv=1) before the common session lines, in: "
             "panel (session lines).", "auto_sec does not add its hook on such a server",
             "Set detection_login_hook: false to run the journal reader only"])
    os.remove(lab.path("etc/pam.d/panel"))
    r = lab.play(on(ctx), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a5 sshd's own file, as the distributions ship it (it reads that file after the common session lines): no refusal",
          r.rc == 0 and not r.has("[R08-P6]") and r.has("one line added with pam-auth-update --enable"), r.n[-500:])

    # R08-P3: the tools are missing
    lab = Lab(ctx, "r-p3")
    refused("R08-P3: no pam-auth-update", lab, {"_det_pam_tool": lab.path("nonexistent/pam-auth-update")},
            ["[R08-P3] auto_sec cannot add its login hook to PAM on localhost with pam-auth-update",
             "pam-auth-update (libpam-runtime) is not there"])
    os.remove(lab.path("usr/bin/timeout"))
    refused("R08-P3: no /usr/bin/timeout", lab, {}, ["[R08-P3]", "/usr/bin/timeout is not there"])
    lab = Lab(ctx, "r-p3b")
    os.remove(lab.path("etc/pam.d/common-session"))
    os.symlink("common-session-noninteractive", lab.path("etc/pam.d/common-session"))
    refused("R08-P3: a common PAM file is a link", lab, {}, ["[R08-P3]", "/etc/pam.d/common-session is a link, not a plain file"])
    # pam-auth-update ignores an option it does not know: without --root the trial would be a real run
    lab = Lab(ctx, "r-p3c")
    mark = os.path.join(lab.base, "tool-was-started")
    fake = os.path.join(lab.base, "old-pam-auth-update")
    pam.write(fake, "#!/bin/sh\n# stands for a pam-auth-update from before that option\necho started >> '%s'\nexit 0\n" % mark, 0o755)
    refused("R08-P3: a pam-auth-update without a --root option", lab, {"_det_pam_tool": fake},
            ["[R08-P3] auto_sec cannot add its login hook to PAM on localhost with pam-auth-update",
             "this pam-auth-update has no --root option, so the change cannot be tried on a copy first"])
    check(WHO, "a5 ... and that pam-auth-update was never started", not os.path.exists(mark))

    # R08-P7: the trial itself changed the server's own PAM files
    lab = Lab(ctx, "r-p7")
    fake = os.path.join(lab.base, "odd-pam-auth-update")
    pam.write(fake, "#!/bin/sh\n# names '--root' and ignores it\necho '# written behind the trial' >> '%s'\nexit 0\n"
              % lab.path("etc/pam.d/common-session"), 0o755)
    r = lab.play(on(ctx, _det_pam_tool=fake))
    check(WHO, "a5 R08-P7: a pam-auth-update that writes the real files during the trial: the run stops, names the file, "
               "and does not say that nothing changed",
          r.rc != 0 and r.has("[R08-P7] While auto_sec tried its PAM change on a copy, the real files on localhost changed: "
                              "/etc/pam.d/common-session.")
          and r.has("auto_sec stops here, before its own PAM change") and not r.has(NOTHING), "rc %s: %s" % (r.rc, r.n[-700:]))
    check(WHO, "a5 ... and role 08 wrote none of its files", not os.path.exists(lab.path("usr/local/sbin/auto-sec-detect")))

    # R08-3: a file with auto_sec's name that auto_sec did not write
    lab = Lab(ctx, "r-3")
    pam.write(lab.path("etc/systemd/system/auto-sec-alert.service"), "[Unit]\nDescription=mine\n")
    refused("R08-3: a unit file with auto_sec's name and no header line", lab, {"detection_login_hook": False},
            ["[R08-3] %s on localhost is not auto_sec's" % lab.path("etc/systemd/system/auto-sec-alert.service"),
             "auto_sec never replaces or removes a file it did not write"])
    r = lab.play()
    check(WHO, "a5 the same file with detection off: no refusal (nothing would be written)", r.rc == 0 and not r.has("[R08-3]"), r.n[-300:])
    refused("R08-3: also for a removal (-e detection_remove=true)", lab, {"detection_enabled": False, "detection_remove": True},
            "[R08-3]")
    lab = Lab(ctx, "r-3b")
    pam.write(lab.path("usr/lib/systemd/system/auto-sec-check.timer"), "[Timer]\nOnCalendar=daily\n")
    refused("R08-3: a unit with one of auto_sec's names in another unit folder", lab, {"detection_login_hook": False},
            ["[R08-3] %s on localhost is not auto_sec's" % lab.path("usr/lib/systemd/system/auto-sec-check.timer")])
    lab = Lab(ctx, "r-3c")
    os.makedirs(lab.path("etc/auto-sec"))
    os.symlink("/dev/null", lab.path("etc/auto-sec/detect.conf"))
    refused("R08-3: a link where the settings file belongs", lab, {"detection_login_hook": False},
            ["[R08-3] %s on localhost is not auto_sec's" % lab.path("etc/auto-sec/detect.conf")])

    # R08-4: no python3
    lab = Lab(ctx, "r-4")
    refused("R08-4: python3 is missing on the server", lab, {"_det_python": "/nonexistent/python3"},
            ["[R08-4] /nonexistent/python3 is missing on localhost", "auto_sec installs no package for them"])

    # R08-7: an earlier undo is pending
    lab = Lab(ctx, "r-7")
    pam.write(lab.path("var/lib/auto-sec/ssh-guard/pending"), "autosec-000000000001\n")
    refused("R08-7: an earlier change still waits for its automatic undo", lab, {},
            ["[R08-7] An earlier auto_sec change on localhost is still waiting for its automatic undo"])

    # R08-6: the login test needs ssh or local mode
    lab = Lab(ctx, "r-6")
    refused("R08-6: not local mode and not Ansible's ssh connection", lab, {"lab_local_mode": False, "ansible_connection": "local"},
            ["[R08-6] After it adds its login hook to PAM, auto_sec tests a brand-new SSH login", 'ansible_connection "local"'])
    eq(WHO, "a5 no refusal started anything or sent a message", (ctx.sink.new(), [c for lab in ctx.labs for c in lab.calls()]), ([], []))


# ---------------------------------------------------------------------- a6
@group
def a6_tags(ctx):
    """Tags: role 08 reads and plans only when it is selected"""
    lab = Lab(ctx, "tags")
    before = snap(lab.root)
    r = lab.play(on(ctx), args=["--tags", "ssh", "-e", "autosec_plan_only=true"])
    check(WHO, "a6 --tags ssh: role 08 is not selected, nothing is read",
          r.rc == 0 and r.has("08 detection: not selected by --tags") and r.out["role_runs"] is False and r.out["plan_08"] == []
          and r.out["report"] == "not checked in this run (role 08 is not selected by --tags)", (r.rc, r.out, r.n[-400:]))
    r = lab.play(on(ctx), args=["--skip-tags", "detection", "-e", "autosec_plan_only=true"])
    check(WHO, "a6 --skip-tags detection: the same", r.rc == 0 and r.out["role_runs"] is False, (r.rc, r.out))
    r = lab.play(on(ctx), args=["--tags", "detection", "-e", "autosec_plan_only=true"])
    check(WHO, "a6 --tags detection: role 08 plans", r.rc == 0 and r.out["role_runs"] is True and len(r.out["plan_08"]) > 10, (r.rc, r.out))
    r = lab.play({"detection_enabled": True}, args=["--tags", "ssh"])
    check(WHO, "a6 R08-1 stops every run, whatever the tags", r.rc != 0 and r.has("[R08-1]"), r.n[-300:])
    eq(WHO, "a6 the lab tree is unchanged", diff(before, snap(lab.root)), [])


# ---------------------------------------------------------------------- a7
@group
def a7_journal_only(ctx):
    """Journal reader only: approval, a real install into the lab, a second run, changes, a test on demand, removal"""
    lab = Lab(ctx, "journal")
    L = lab.root
    pristine = snap(L)
    pam_before = lab.pam_files()
    v = on(ctx, detection_login_hook=False)

    # approval
    r = lab.play(dict(v, autosec_require_approval=True))
    pid = r.plan_id()
    check(WHO, "a7 with autosec_require_approval the install needs your OK (R00-4), and nothing changes",
          r.rc != 0 and r.has("[R00-4]") and bool(pid) and diff(pristine, snap(L)) == [], (r.rc, pid, diff(pristine, snap(L))))
    r = lab.play(dict(v, autosec_require_approval=True), args=["-e", "autosec_approve=000000000000"])
    check(WHO, "a7 another plan id is refused (R00-5)", r.rc != 0 and r.has("[R00-5]") and diff(pristine, snap(L)) == [], r.rc)

    # the install
    r = lab.play(dict(v, autosec_require_approval=True), args=["-e", "autosec_approve=" + pid])
    if not eq(WHO, "a7 the approved install passes", r.rc, 0):
        info(WHO, "log: " + r.n[-1500:])
        return
    modes = {rel: (stat.S_IMODE(os.lstat(lab.path(rel)).st_mode) if os.path.exists(lab.path(rel)) else None) for rel in
             ["usr/local/sbin/auto-sec-detect", "etc/auto-sec/detect.conf", "etc/auto-sec", "var/spool/auto-sec",
              "var/spool/auto-sec/events", "var/lib/auto-sec/detect"] + ["etc/systemd/system/" + u for u in UNIT_FILES]}
    want = {rel: 0o644 for rel in modes}
    want.update({"usr/local/sbin/auto-sec-detect": 0o700, "etc/auto-sec/detect.conf": 0o600, "etc/auto-sec": 0o700,
                 "var/spool/auto-sec": 0o700, "var/spool/auto-sec/events": 0o700, "var/lib/auto-sec/detect": 0o700})
    eq(WHO, "a7 the program (0700), the settings (0600), four root-only folders and eight unit files (0644) are there", modes, want)
    eq(WHO, "a7 the installed files are byte for byte the role's files",
       [n for n, src in [("usr/local/sbin/auto-sec-detect", "auto-sec-detect")] + [("etc/systemd/system/" + u, u) for u in UNIT_FILES
                                                                                    if u != "auto-sec-alive.timer"]
        if sha(lab.path(n)) != sha(os.path.join(pam.FILES, src))], [])
    eq(WHO, "a7 the login hook is not installed, and no PAM file or record changed",
       (os.path.exists(lab.path("usr/local/sbin/auto-sec-login-hook")), lab.pam_files()), (False, pam_before))
    links = {u: (os.readlink(lab.path("etc/systemd/system/%s/%s" % (WANTS[u], u)))
                 if os.path.islink(lab.path("etc/systemd/system/%s/%s" % (WANTS[u], u))) else None) for u in UNITS}
    eq(WHO, "a7 five links start the units at boot (no systemctl enable)", links, {u: lab.path("etc/systemd/system/" + u) for u in UNITS})
    eq(WHO, "a7 systemd was asked to start the five units in order, and nothing else (no daemon-reload for new unit files)",
       lab.calls(), ["start " + u for u in UNITS])
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(lab.path("etc/auto-sec/detect.conf"))
    eq(WHO, "a7 the settings file holds your values (and breakin = false: no break-in watcher)",
       {k: cp.get("detect", k) for k in ("telegram_chat_id", "quiet_accounts", "quiet_ssh_keys", "alive_time", "login_hook", "breakin",
                                         "api_base")},
       {"telegram_chat_id": "-100123", "quiet_accounts": "auditor", "quiet_ssh_keys": QUIET_FP, "alive_time": "09:00",
        "login_hook": "false", "breakin": "false", "api_base": ctx.sink.api})
    eq(WHO, "a7 nothing of the break-in alerts was installed (detection_breakin: false is the default)",
       [rel for rel in snap(L) if "breakin" in rel], [])
    detect.ROOT = L
    try:
        got = detect.load_conf()
    finally:
        detect.ROOT = ""
    eq(WHO, "a7 the settings say buttons = false and hold no other line of the buttons; the real auto-sec-detect reads that as off; "
            "and nothing of the buttons was installed (detection_buttons: false is the default)",
       (cp.get("detect", "buttons"), [k for k in ("button_users", "never_stop", "never_lock", "block") if cp.has_option("detect", k)],
        got["buttons"], got["bad"], [rel for rel in snap(L) if "auto-sec-act" in rel or "auto-sec-buttons" in rel or rel.endswith("/orders")
                                     or rel.endswith("/listen") or rel.endswith("/actions") or rel.endswith("auto-sec/act")]),
       ("false", [], False, [], []))
    eq(WHO, "a7 its first line is auto_sec's header",
       read(lab.path("etc/auto-sec/detect.conf")).split("\n")[0],
       "# Written by auto_sec (role 08). auto_sec changes this file only while this line is first.")
    check(WHO, "a7 the timer file holds the daily time", "OnCalendar=*-*-* 09:00:00" in read(lab.path("etc/systemd/system/auto-sec-alive.timer")))
    msgs = ctx.sink.new(wait=5)
    m = re.search(r"Check Telegram for auto_sec test ([0-9a-f]{8})", r.n)
    check(WHO, "a7 the run prints the id of its test message, and that message is in the chat",
          bool(m) and len(msgs) == 1 and msgs[0].startswith("auto_sec test %s: alerts from localhost reach this chat." % (m.group(1) if m else "?")),
          (m.group(0) if m else None, msgs))
    check(WHO, "a7 the run says that the message went to the test sink, not to Telegram", r.has("(TEST MODE: it went to the sink on the server, not to Telegram.)"))
    eq(WHO, "a7 the status after the run, for the report",
       (r.after["status"]["verdict"], r.after["report"]),
       ("on", "detection: on, last alive message never (journal reader only); a test message went out in this run"))
    mark = lab.path("run/auto-sec/detect-planned")
    age = time.time() - os.stat(mark).st_mtime if os.path.exists(mark) else -1
    check(WHO, "a7 the mark that keeps stop messages quiet during a run is set to run out 20 s after the run",
          860 < age < 1100, age)
    check(WHO, "a7 the real sender runs against the lab", lab.sender_pid() > 0 and os.path.exists("/proc/%d" % lab.sender_pid()))

    # a login, end to end: a journal line -> the queue -> the sender -> the chat
    lab.event(fixture(kind="accepted", method="password", user="root"))
    msgs = ctx.sink.new(wait=15)
    check(WHO, "a7 a root login with a password, as the journal reader would write it: one message from the installed sender",
          len(msgs) == 1 and "root logged in over SSH with a PASSWORD" in msgs[0] and "203.0.113.5" in msgs[0] and "localhost" in msgs[0], msgs)
    check(WHO, "a7 the message holds no token", all(TOKEN not in t for t in msgs))
    rec = fixture(kind="accepted", method="publickey", user="root", fp=QUIET_FP)
    lab.event(rec)
    time.sleep(4)
    eq(WHO, "a7 a root login with the quiet key: no message", ctx.sink.new(), [])
    eq(WHO, "a7 ... and it is counted", lab.status().get("day", {}).get("quiet"), 1)

    # the daily message, and what the next run says
    lab.detect("alive")
    msgs = ctx.sink.new(wait=15)
    check(WHO, "a7 the daily message goes out with the counts", len(msgs) == 1 and msgs[0].startswith("auto_sec alive: "), msgs)
    installed = snap(L, skip=("var/lib/auto-sec/detect", "var/spool/auto-sec/events"))
    lab.calls()
    r = lab.play(v)
    check(WHO, "a7 the second run: no change, and the plan says 'detection: on, last alive message <time>'",
          r.rc == 0 and r.has("08 detection: no change") and bool(re.search(r"08 detection: detection: on, last alive message 20\d\d-\d\d-\d\d \d\d:\d\d:\d\d UTC", r.n))
          and r.out["plan_08"] == [] and r.out["apply"] is False, (r.rc, r.n[-800:]))
    check(WHO, "a7 the plan says loudly that this is the test sink", r.has("TEST MODE: messages go to a sink on the server itself, not to Telegram"))
    check(WHO, "a7 the report line of that run", re.fullmatch(r"detection: on, last alive message 20[0-9: -]+ UTC \(journal reader only\)", r.after["report"]) is not None,
          r.after["report"])
    eq(WHO, "a7 the second run wrote nothing, started nothing, sent nothing",
       (diff(installed, snap(L, skip=("var/lib/auto-sec/detect", "var/spool/auto-sec/events"))), lab.calls(), ctx.sink.new()), ([], [], []))

    # a changed setting
    r = lab.play(dict(v, detection_quiet_accounts=["auditor", "cve-patcher"]))
    check(WHO, "a7 a new quiet account: the plan replaces the settings and restarts the sender and the reader",
          r.rc == 0 and r.has("08 detection: replace: %s/etc/auto-sec/detect.conf (0600)" % L) and r.has("quiet accounts: auditor, cve-patcher")
          and r.has("restart: auto-sec-alert.service: the sender (restart)") and r.has("restart: auto-sec-login-watch.service: the journal reader (restart)")
          and not r.has("daemon-reload: systemd"), (r.rc, r.n[-900:]))
    eq(WHO, "a7 ... systemd restarted those two, nothing else", lab.calls(), ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service"])
    eq(WHO, "a7 ... a test message went out, and no 'the watcher was stopped' message", [t[:13] for t in ctx.sink.new(wait=5)], ["auto_sec test"])
    v2 = dict(v, detection_quiet_accounts=["auditor", "cve-patcher"], detection_heartbeat_time="07:30", detection_test_alert=False)
    open(os.path.join(lab.sd, "pending"), "w").close()
    r = lab.play(v2)
    check(WHO, "a7 R08-5: a changed unit file needs a daemon-reload, which would load unit edits of yours: refused",
          r.rc != 0 and r.has("[R08-5] localhost has unit edits systemd has not loaded yet: lab-edited.service") and r.has(NOTHING), (r.rc, r.n[-500:]))
    # auto_sec's own units may be loaded by that daemon-reload. The undo's boot unit is one: a run
    # that updates it reloads nothing, so its edit is still unloaded when the next run comes.
    with open(os.path.join(lab.sd, "pending"), "w", encoding="ascii") as fh:
        fh.write("auto-sec-ssh-guard-boot.service\nauto-sec-alive.timer\n")
    lab.calls()
    ctx.sink.new()
    r = lab.play(v2)
    os.remove(os.path.join(lab.sd, "pending"))
    check(WHO, "a7 unloaded edits only in auto_sec's own units (the undo's boot unit) are no refusal",
          r.rc == 0 and not r.has("[R08-5]"), (r.rc, r.n[-500:]))
    check(WHO, "a7 a new daily time: the timer file is replaced, with a daemon-reload, and no test message when detection_test_alert is false",
          r.rc == 0 and r.has("replace: %s/etc/systemd/system/auto-sec-alive.timer: daily at 07:30 server time" % L)
          and r.has("daemon-reload: systemd (a detection unit file changes)") and r.has("timer: auto-sec-alive.timer: the daily message (restart)")
          and not r.has("one test message now"), (r.rc, r.n[-900:]))
    eq(WHO, "a7 ... daemon-reload first, then the restarts",
       lab.calls(), ["daemon-reload", "restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "restart auto-sec-alive.timer"])
    check(WHO, "a7 ... the timer file holds the new time", "OnCalendar=*-*-* 07:30:00" in read(lab.path("etc/systemd/system/auto-sec-alive.timer")))
    eq(WHO, "a7 ... no message", ctx.sink.new(wait=2, want=1), [])

    # a test message on demand
    r = lab.play(dict(v2, detection_test_alert=True))
    m = re.search(r"Check Telegram for auto_sec test ([0-9a-f]{8})", r.n)
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a7 -e detection_test_alert=true on a run that changes nothing else: one test message, its id printed",
          r.rc == 0 and bool(m) and len(msgs) == 1 and (m.group(1) if m else "?") in msgs[0]
          and r.has("08 detection: network-call: one test message now") and lab.calls() == [], (r.rc, msgs, r.n[-500:]))

    # off again: nothing is removed
    r = lab.play({"detection_enabled": False, "telegram_bot_token": TOKEN, "telegram_chat_id": "-100123"})
    check(WHO, "a7 detection_enabled: false on an installed server removes nothing, and says how to remove (N08-1)",
          r.rc == 0 and r.has("08 detection: no change") and r.has("[N08-1] login alerts of an earlier run stay on this server and keep working")
          and r.after["report"].endswith("; detection_enabled is false, and that removes nothing") and lab.calls() == [], (r.rc, r.n[-700:]))

    # dead
    sender = lab.sender_pid()
    os.kill(sender, signal.SIGKILL)
    os.remove(os.path.join(lab.sd, "unit.auto-sec-alert.service"))
    old = time.time() - 3600
    os.utime(lab.path("var/lib/auto-sec/detect/sender.alive"), (old, old))
    r = lab.play(v2, args=["-e", "autosec_plan_only=true"])
    check(WHO, "a7 the sender is gone: the plan says 'detection: DEAD since <time>' (W08-2) and plans to start it",
          r.rc == 0 and bool(re.search(r"\[W08-2\] WARNING: detection: DEAD since 20\d\d-\d\d-\d\d \d\d:\d\d:\d\d UTC \(the sender is not running", r.n))
          and r.has("08 detection: start: auto-sec-alert.service: the sender (start)") and r.out["status"]["verdict"] == "dead"
          and r.out["report"].startswith("detection: DEAD since 20"), (r.rc, r.out and r.out["report"], r.n[-900:]))
    run_out(lab)
    c = lab.detect("check")
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a7 the independent checker says so in the chat by itself (it does not need the sender)",
          len(msgs) == 1 and msgs[0].startswith("auto_sec detection problem: localhost") and "the sender is not running" in msgs[0]
          and "repeats every hour" in msgs[0], (c.returncode, msgs))
    run_out(lab)
    lab.detect("check")
    eq(WHO, "a7 ... once, not at every check", ctx.sink.new(wait=2), [])
    r = lab.play(v2)
    check(WHO, "a7 the next run starts it again: detection is on", r.rc == 0 and r.after["status"]["verdict"] == "on"
          and lab.calls() == ["start auto-sec-alert.service"], (r.rc, r.after, r.n[-600:]))
    run_out(lab)
    lab.detect("check")
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a7 ... and the checker says that it works again", len(msgs) == 1 and msgs[0].startswith("auto_sec detection is working again on localhost"), msgs)

    # a unit stops: silent in the 20 s after an auto_sec run restarted units, a message after that
    t = time.time() - 880                     # the file time the role gives the mark when it is done
    os.utime(mark, (t, t))
    s = lab.detect("stopped", "auto-sec-alert.path")
    eq(WHO, "a7 a detection unit stops within 20 s of the run that restarted units: no stop message", (s.returncode, ctx.sink.new(wait=2)), (0, []))
    t = time.time() - 901
    os.utime(mark, (t, t))
    s = lab.detect("stopped", "auto-sec-login-watch.service", "exit-code")
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a7 a detection unit stops outside an auto_sec run: the stop message goes out",
          s.returncode == 0 and len(msgs) == 1 and msgs[0].startswith("auto_sec: the watcher on localhost was stopped.")
          and "auto-sec-login-watch.service (exit-code)" in msgs[0], msgs)

    # removal
    off = {"detection_enabled": False, "detection_remove": True, "telegram_bot_token": TOKEN, "telegram_chat_id": "-100123"}
    before = snap(L)
    lab.calls()
    r = lab.play(off, args=["-e", "autosec_plan_only=true"])
    lines = (["08 detection: network-call: one last message, from the server to api.telegram.org: login alerts are being taken out"]
             + ["stop: " + u for u in UNITS]
             + ["remove: %s/etc/systemd/system/%s/%s (a link)" % (L, WANTS[u], u) for u in UNITS]
             + ["remove: %s/etc/systemd/system/%s" % (L, u) for u in UNIT_FILES]
             + ["remove: %s/usr/local/sbin/auto-sec-detect" % L, "remove: %s/etc/auto-sec/detect.conf" % L,
                "remove: auto_sec's own files in %s/var/spool/auto-sec/events and %s/var/lib/auto-sec/detect, then the folders that are empty: "
                "%s/etc/auto-sec, %s/var/spool/auto-sec, %s/var/spool/auto-sec/events, %s/var/lib/auto-sec/detect" % (L, L, L, L, L, L),
                "daemon-reload: systemd (the detection units are gone)",
                "server: 0 files, 0 packages, 1 services (re)started, 0 firewall rules, 1 outside service(s) called, 16 removed, 5 unit(s) stopped"])
    eq(WHO, "a7 removal, plan only: every link, file and folder that goes is listed, and nothing of PAM",
       ([ln for ln in lines if not r.has(ln)], r.has("pam-auth-update --remove"), r.rc), ([], False, 0))
    eq(WHO, "a7 ... and the plan changed nothing", (diff(before, snap(L, )), lab.calls(), ctx.sink.new()), ([], [], []))
    r = lab.play(off)
    if not eq(WHO, "a7 the removal passes", r.rc, 0):
        info(WHO, "log: " + r.n[-1500:])
        return
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a7 one last message says that login alerts are being taken out",
          len(msgs) == 1 and msgs[0].startswith("auto_sec: login alerts are being taken out of localhost by an auto_sec run"), msgs)
    eq(WHO, "a7 systemd: the units stopped, then daemon-reload, then every stopped unit's failed mark is forgotten",
       lab.calls(), ["stop " + " ".join(reversed(UNITS)) + " auto-sec-alive.service auto-sec-check.service", "daemon-reload",
                     "reset-failed auto-sec-notify@*.service " + " ".join(reversed(UNITS))
                     + " auto-sec-alive.service auto-sec-check.service"])
    check(WHO, "a7 the sender is gone", not os.path.exists("/proc/%d" % lab.sender_pid()) if lab.sender_pid() else True)
    left = diff(pristine, snap(L))
    eq(WHO, "a7 after the removal the lab tree is as it was before the install, but for two empty folders others may share",
       left, ["etc/systemd/system/paths.target.wants", "var/lib/auto-sec"])
    eq(WHO, "a7 ... and the PAM files were never touched", lab.pam_files(), pam_before)
    eq(WHO, "a7 the report line", r.after["report"], "taken out by this run (-e detection_remove=true)")
    r = lab.play(off)
    check(WHO, "a7 a second removal run: nothing to do, and it says so",
          r.rc == 0 and r.has("08 detection: no change") and r.has("removal: nothing of auto_sec's detection is on this server")
          and lab.calls() == [] and ctx.sink.new() == [], (r.rc, r.n[-500:]))
    r = lab.play({"detection_enabled": False, "detection_test_alert": True})
    check(WHO, "a7 a test message asked for where nothing is installed: said, not sent",
          r.rc == 0 and r.has("a test message was asked for (-e detection_test_alert=true), but login alerts are not installed on this server")
          and ctx.sink.new() == [], (r.rc, r.n[-500:]))


# ---------------------------------------------------------------------- a8
@group
def a8_hook(ctx):
    """Both sensors: the PAM change under the real undo guard, with the release's real pam-auth-update"""
    for release in ("noble", "jammy"):
        who = "role-" + release
        lab = Lab(ctx, "hook-" + release, release)
        L = lab.root
        pristine = snap(L)
        pam_before = lab.pam_files()
        v = on(ctx)
        if lab.tree.reads_first:
            r = lab.play(v, args=["-e", "autosec_plan_only=true"])
            check(who, "a8 this pam-auth-update cannot try a new profile on a copy: the plan says so (N08-6) and still lists the PAM change",
                  r.rc == 0 and r.has("[N08-6] NOTE: pam-auth-update on localhost reads its profiles before its --root option")
                  and r.has("08 pam: this server's pam-auth-update cannot try a new profile on a copy")
                  and r.has("one line added with pam-auth-update --enable"), (r.rc, r.n[-900:]))
        r = lab.play(v)
        if not eq(who, "a8 the install with the login hook passes", r.rc, 0):
            info(who, "log: " + r.n[-2500:])
            continue
        sess = lab.session()
        eq(who, "a8 common-session holds auto_sec's one line, once, and the hook file is in place (0700)",
           (sess.count(LINE), stat.S_IMODE(os.stat(lab.path("usr/local/sbin/auto-sec-login-hook")).st_mode)), (1, 0o700))
        now = lab.pam_files()
        eq(who, "a8 only common-session, pam-auth-update's two records and the new profile changed",
           sorted(k for k in now if now[k] != pam_before[k]),
           ["etc/pam.d/common-session", "usr/share/pam-configs/" + NAME, "var/lib/pam/seen", "var/lib/pam/session"])
        eq(who, "a8 the profile is the role's file (0644)",
           (sha(lab.path("usr/share/pam-configs/" + NAME)), stat.S_IMODE(os.stat(lab.path("usr/share/pam-configs/" + NAME)).st_mode)),
           (sha(pam.PROFILE), 0o644))
        g = lab.guard_calls()
        gdir = lab.path("var/lib/auto-sec/ssh-guard")
        eq(who, "a8 the real undo guard was armed for a PAM change with a timer, on the 11 PAM files and the profile, then disarmed",
           (len([c for c in g if c.startswith("systemd-run ") and " revert autosec-" in c]), os.path.exists(gdir + "/run/pam"),
            read(gdir + "/run/count").strip(), read(gdir + "/run/result").split()[0], os.path.exists(gdir + "/pending")),
           (1, True, "12", "disarmed", False))
        st = {}
        end = time.monotonic() + 15
        while time.monotonic() < end:
            st = lab.status()
            if st.get("day", {}).get("by_root") == 1:
                break
            time.sleep(0.5)
        kept = json.loads(read(lab.path("var/lib/auto-sec/detect/pam-before.json")))
        eq(who, "a8 the checksums of the PAM files from before the install are kept on the server (0600)",
           (kept, stat.S_IMODE(os.stat(lab.path("var/lib/auto-sec/detect/pam-before.json")).st_mode)),
           ({"/" + k: h for k, h in pam_before.items() if "pam-configs" not in k}, 0o600))
        eq(who, "a8 detection is on with both sensors, and the login test's own event came through the hook's queue",
           (st.get("verdict"), st.get("mode"), st.get("problems"), st.get("last_hook", 0) > time.time() - 300,
            st.get("day", {}).get("by_root")), ("on", "hook+journal", [], True, 1))
        msgs = ctx.sink.new(wait=5)
        eq(who, "a8 one test message, and no alert for the run's own login test (su by root)", [t[:13] for t in msgs], ["auto_sec test"])
        check(who, "a8 the report line", r.after["report"].endswith("(login hook and journal reader); a test message went out in this run"),
              r.after["report"])
        lab.calls()
        installed = snap(L, skip=("var/lib/auto-sec/detect", "var/spool/auto-sec/events", "var/lib/auto-sec/ssh-guard"))
        r = lab.play(v)
        check(who, "a8 the second run changes nothing (the trial says the line is already there)",
              r.rc == 0 and r.has("08 detection: no change") and lab.calls() == [] and ctx.sink.new() == []
              and diff(installed, snap(L, skip=("var/lib/auto-sec/detect", "var/spool/auto-sec/events", "var/lib/auto-sec/ssh-guard"))) == [],
              (r.rc, r.n[-600:]))
        r = lab.play(dict(v, detection_login_hook=False), args=["-e", "autosec_plan_only=true"])
        check(who, "a8 detection_login_hook: false afterwards removes nothing: the hook stays in PAM and keeps working (N08-2)",
              r.rc == 0 and r.has("[N08-2] detection_login_hook is false, but the login hook of an earlier run is still in PAM and keeps working")
              and r.has("08 detection: no change"), (r.rc, r.n[-600:]))

        # the checker notices a PAM line that went away
        text = read(lab.path("etc/pam.d/common-session"))
        pam.write(lab.path("etc/pam.d/common-session"), text.replace(LINE + "\n", ""))
        run_out(lab)
        lab.detect("check")
        msgs = ctx.sink.new(wait=5)
        check(who, "a8 someone takes the hook's line out of PAM: the checker says so in the chat",
              len(msgs) == 1 and "the login hook's line is no longer in /etc/pam.d/common-session" in msgs[0], msgs)
        pam.write(lab.path("etc/pam.d/common-session"), text)
        run_out(lab)
        lab.detect("check")
        ctx.sink.new(wait=5)

        # removal: byte for byte
        off = {"detection_enabled": False, "detection_remove": True, "telegram_bot_token": TOKEN, "telegram_chat_id": "-100123"}
        r = lab.play(off, args=["-e", "autosec_plan_only=true"])
        check(who, "a8 removal, plan only: the PAM line, the profile and the undo are listed, and the note promises byte for byte",
              r.rc == 0 and r.has("write: /etc/pam.d/common-session: auto_sec's line taken out with pam-auth-update --remove (it also updates its own records in /var/lib/pam and in debconf's database); put back after 300 s unless a login test works")
              and r.has("remove: %s/usr/share/pam-configs/%s" % (L, NAME))
              and r.has("08 pam: tried on a copy: exactly auto_sec's line goes; after that the common PAM files are byte for byte as they were before detection was installed")
              and r.has("18 removed, 5 unit(s) stopped"), (r.rc, r.n[-1200:]))
        lab.guard_calls()
        r = lab.play(off)
        if not eq(who, "a8 the removal passes", r.rc, 0):
            info(who, "log: " + r.n[-2500:])
            continue
        eq(who, "a8 after the removal the common PAM files and pam-auth-update's records are byte for byte what they were before the install",
           lab.pam_files(), pam_before)
        left = diff(pristine, snap(L, skip=("var/lib/auto-sec/ssh-guard",)))
        eq(who, "a8 and the lab tree is as before, but for two empty folders others may share and the undo guard's own state",
           left, ["etc/systemd/system/paths.target.wants", "var/lib/auto-sec"])
        check(who, "a8 the result says it", r.has("Login alerts are out of localhost. PAM: tried on a copy: exactly auto_sec's line goes; after that the common PAM files are byte for byte as they were before detection was installed"),
              r.n[-700:])
        eq(who, "a8 the last message went out", [t[:42] for t in ctx.sink.new(wait=5)], ["auto_sec: login alerts are being taken out"])
        lab.calls()


# ---------------------------------------------------------------------- a9
@group
def a9_undo(ctx):
    """The PAM change is undone when a login test fails, when the result is not what the trial showed, and on CI's injected failure"""
    def failing(name, what, extra, env, texts):
        lab = Lab(ctx, name)
        pam_before = lab.pam_files()
        if callable(extra):
            extra = extra(lab)
        r = lab.play(on(ctx, **extra), env=env)
        texts = [texts] if isinstance(texts, str) else texts
        check(WHO, "a9 %s: the run stops and says that the files are back" % what,
              r.rc != 0 and all(r.has(t) for t in texts)
              and r.has("auto_sec put the common PAM files, /var/lib/pam and its profile back as they were before this step"),
              (r.rc, r.n[-1200:]))
        eq(WHO, "a9 ... the common PAM files and records are byte for byte as before, and the profile is gone again", lab.pam_files(), pam_before)
        res = lab.path("var/lib/auto-sec/ssh-guard/run/result")
        eq(WHO, "a9 ... the real undo guard reverted, and nothing is pending",
           (read(res).split()[0] if os.path.exists(res) else None, os.path.exists(lab.path("var/lib/auto-sec/ssh-guard/pending"))),
           ("reverted", False))
        st = lab.status()
        check(WHO, "a9 ... the journal reader and the sender stay installed and on; the status names the missing hook line",
              st.get("verdict") == "on" and any("the login hook's line is no longer in /etc/pam.d/common-session" in p for p in st.get("problems", [])), st)
        ctx.sink.new(wait=1)
        return lab

    failing("undo-su", "the login test (su) fails", {}, {"LAB_SU_RC": "1"}, "[M08-4] A login test failed on localhost after the PAM change: su on the server: rc 1")
    # (lab) the real pam-auth-update is pointed at another tree, so this lab's files stay as they were
    other = Lab(ctx, "undo-m083-elsewhere")
    lab = failing("undo-m083", "pam-auth-update did not write what the trial showed",
                  {"_det_pam_real_args": ["--root", other.root]}, {},
                  ["[M08-3] After pam-auth-update on localhost", "not what the trial showed"])
    failing("undo-inject", "CI's injected failure (autosec_ci_inject_pam_fail)", {"autosec_ci_inject_pam_fail": True},
            {"AUTOSEC_CI_INJECT_FAILURE": "pam"}, ["[M08-4]", "injected by autosec_ci_inject_pam_fail (CI only)"])
    # after a failed PAM step the next run tries again and succeeds
    r = lab.play(on(ctx))
    check(WHO, "a9 the next run plans only the PAM change and a test message, and makes it",
          r.rc == 0 and lab.session().count(LINE) == 1 and lab.status().get("problems") == []
          and not r.has("write: %s/usr/local/sbin/auto-sec-detect" % lab.root), (r.rc, r.n[-900:]))
    ctx.sink.new(wait=3)

    # M08-1: a file changes between the plan and the apply phase
    lab = Lab(ctx, "m081")
    planted = lab.path("etc/systemd/system/auto-sec-alert.path")
    r = lab.play(on(ctx, detection_login_hook=False), env={"LAB_ON_SHOW": "echo planted > '%s'" % planted})
    check(WHO, "a9 M08-1: a file with auto_sec's name appears after the plan was made: role 08 writes nothing",
          r.rc != 0 and r.has("[M08-1] A file of auto_sec's login alerts on localhost changed during this run")
          and not os.path.exists(lab.path("etc/auto-sec")) and not os.path.exists(lab.path("usr/local/sbin/auto-sec-detect"))
          and read(planted) == "planted\n" and lab.calls() == [], (r.rc, r.n[-600:]))


# --------------------------------------------------------------------- a10
@group
def a10_changes_since(ctx):
    """A removal says so when the PAM files are no longer what they were before the install"""
    lab = Lab(ctx, "since")
    r = lab.play(on(ctx))
    if not eq(WHO, "a10 an install with the hook", r.rc, 0):
        info(WHO, "log: " + r.n[-1500:])
        return
    ctx.sink.new(wait=3)
    # another package's profile comes and is applied by its own postinst
    pam.write(lab.path("usr/share/pam-configs/other"), pam.OTHER_PROFILE)
    p = lab.tree.pau("--package")
    check(WHO, "a10 (lab) another package's PAM profile is applied after the install", p.returncode == 0 and "pam_other.so" in read(lab.path("etc/pam.d/common-session")))
    off = {"detection_enabled": False, "detection_remove": True, "telegram_bot_token": TOKEN, "telegram_chat_id": "-100123"}
    r = lab.play(off, args=["-e", "autosec_plan_only=true"])
    check(WHO, "a10 the removal's note: NOT as before the install, and which files changed by something else",
          r.rc == 0 and r.has("after that the common PAM files are NOT as they were before detection was installed (/etc/pam.d/common-session, "
                              "/etc/pam.d/common-session-noninteractive, /var/lib/pam/seen, /var/lib/pam/session, "
                              "/var/lib/pam/session-noninteractive changed since, by something else)"),
          (r.rc, r.n[-900:]))
    r = lab.play(off)
    sess = lab.session()
    check(WHO, "a10 the removal takes out auto_sec's line and leaves the other package's",
          r.rc == 0 and sess.count(LINE) == 0 and any("pam_other.so" in x for x in sess) and not os.path.exists(lab.path("usr/share/pam-configs/" + NAME)),
          (r.rc, r.n[-900:]))
    ctx.sink.new(wait=3)

    # journal reader only first, the hook later
    lab = Lab(ctx, "later")
    r = lab.play(on(ctx, detection_login_hook=False))
    ctx.sink.new(wait=3)
    lab.calls()
    r = lab.play(on(ctx))
    check(WHO, "a10 journal reader only first, the login hook in a later run: the hook file, the settings and the PAM line are planned and made",
          r.rc == 0 and r.has("08 detection: write: %s/usr/local/sbin/auto-sec-login-hook" % lab.root)
          and r.has("replace: %s/etc/auto-sec/detect.conf" % lab.root) and r.has("one line added with pam-auth-update --enable")
          and lab.session().count(LINE) == 1 and lab.status().get("mode") == "hook+journal" and lab.status().get("verdict") == "on",
          (r.rc, r.n[-900:]))
    eq(WHO, "a10 ... the sender and the reader were restarted for the new settings", lab.calls(), ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service"])
    ctx.sink.new(wait=3)


# --------------------------------------------------------------------- a11
@group
def a11_secrets(ctx):
    """The token is in no output"""
    lab = Lab(ctx, "vvv")
    r = lab.play(on(ctx, detection_login_hook=False), args=["-vvv", "--diff"])
    eq(WHO, "a11 an install with -vvv --diff passes", r.rc, 0)
    ctx.sink.new(wait=3)
    check(WHO, "a11 the Telegram token is in no output of any run of this suite (%d runs, also -vvv --diff)" % len(ctx.logs),
          all(TOKEN not in log and TOKEN.split(":")[1] not in log for log in ctx.logs))
    check(WHO, "a11 it is in the settings file on the server, and only there",
          TOKEN in read(lab.path("etc/auto-sec/detect.conf"))
          and [rel for rel, (kind, _m, _h) in snap(lab.root).items() if kind == "file" and rel != "etc/auto-sec/detect.conf"
               and TOKEN.encode() in open(lab.path(rel), "rb").read()] == [])


# ------------------------------------------------------------ break-in alerts
BK_UNIT = "auto-sec-breakin-watch.service"
BK_BIN = "usr/local/sbin/auto-sec-breakin"
BK_CONF = "etc/auto-sec/breakin.conf"
BK_UNIT_FILE = "etc/systemd/system/" + BK_UNIT
BK_LINK = "etc/systemd/system/multi-user.target.wants/" + BK_UNIT
BK_DIR = "var/lib/auto-sec/breakin"
LOGINS = "var/lib/auto-sec/detect/logins"
BK_NOW = ("network-call: from now on, from the server to api.telegram.org: a message when a service runs a program from /tmp or "
          "from memory, when a network service starts a command line or a download tool or looks around, when something changes in "
          "the places intruders use to come back, %sand, after %s of learning, when a service starts a program it never started before")
OFF_BK = {"detection_enabled": False, "detection_remove": True, "telegram_bot_token": TOKEN, "telegram_chat_id": "-100123"}


def bk(ctx, **more):
    """Login alerts (journal reader only: no PAM step) with break-in alerts."""
    v = on(ctx, detection_login_hook=False, detection_breakin=True)
    v.update(more)
    return v


def bk_things(lab):
    """What is in the lab of the break-in part: paths (relative), sorted."""
    return sorted(rel for rel in snap(lab.root) if "breakin" in rel or rel == LOGINS or rel.startswith(LOGINS + "/"))


def quiet_login(ctx, lab):
    """A root login with the quiet key, as the journal reader would write it: no message, and (with
    breakin = true) the real sender keeps its note for the watcher. Returns the names of the notes."""
    lab.event(fixture(kind="accepted", method="publickey", user="root", fp=QUIET_FP))
    end = time.monotonic() + 15
    while time.monotonic() < end and not (os.path.isdir(lab.path(LOGINS)) and os.listdir(lab.path(LOGINS))):
        time.sleep(0.3)
    lab.calls()
    ctx.sink.new(wait=1)
    return sorted(os.listdir(lab.path(LOGINS))) if os.path.isdir(lab.path(LOGINS)) else None


def bk_installed(ctx, attr, name):
    """The lab an earlier group left with break-in alerts installed and a note about a login in
    it, or a new one (when this group is run alone)."""
    lab = getattr(ctx, attr, None)
    if lab is None or not os.path.exists(lab.path(BK_UNIT_FILE)):
        lab = Lab(ctx, name)
        r = lab.play(bk(ctx, detection_test_alert=False))
        if not eq(WHO, "(lab) an install with break-in alerts for %s" % name, r.rc, 0):
            info(WHO, "log: " + r.n[-1500:])
            return None
    there = os.listdir(lab.path(LOGINS)) if os.path.isdir(lab.path(LOGINS)) else []
    if not there and not quiet_login(ctx, lab):
        check(WHO, "(lab) the sender keeps a note about a login in %s" % lab.path(LOGINS), False)
        return None
    return lab


def watcher_names():
    """Every name the REAL watcher uses in its own folder, read from its source: os.path.join(P(STATE), "<name>").
    The role's removal must know each one (_det_kept in the role's defaults): a name it does not know stays on
    the server, and the removal stops and says so."""
    with open(os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-breakin"), encoding="utf-8") as fh:
        return sorted(set(re.findall(r'os\.path\.join\(P\(STATE\), "([A-Za-z0-9._-]+)"\)', fh.read())))


def watcher_files(lab, quiet=(), services=None, problems=(), every=False):
    """What a running watcher keeps in its folder (the lab has no watcher: the kernel part needs root).
    every: also each name the real program's source has for that folder, with the ".new" file it is written
    through."""
    d = lab.path(BK_DIR)
    now = int(time.time())
    units = services if services is not None else {"cron.service": {"/usr/sbin/cron": now, "/bin/sh": now}}
    with open(os.path.join(d, "known.json"), "w", encoding="utf-8") as fh:
        json.dump({"v": 1, "learn_from": now - 3600, "armed_at": 0, "units": units}, fh)
    with open(os.path.join(d, "status.json"), "w", encoding="utf-8") as fh:
        json.dump({"v": 1, "t": now, "started": now - 3600, "pid": 4242, "mode": "learning", "learn_from": now - 3600,
                   "learn_until": now - 3600 + 7 * 86400, "armed_at": 0, "services": len(units),
                   "programs": sum(len(p) for p in units.values()), "execs": 1234, "last_alert": 0, "marks": 3, "marks_failed": [],
                   "overflow": 0, "places": 412, "places_last": now - 30, "quiet_changes": list(quiet), "problems": list(problems),
                   "notes": [], "recon": "on", "test_mode": True, "line": "", "counts": {}}, fh)
    for name, data in (("places.json", b"{}"), ("key", os.urandom(32)), ("status.json.new", b"{")):
        with open(os.path.join(d, name), "wb") as fh:
            fh.write(data)
    if every:
        names = watcher_names()
        check(WHO, "(lab) the watcher's source names the files it keeps in its folder: %s" % ", ".join(names),
              {"known.json", "places.json", "key", "status.json", "watch.alive"} <= set(names), names)
        for name in names:
            # (the heartbeat is touched in place; every other file is written as <name>.new and renamed)
            for path in (os.path.join(d, name),) + (() if name == "watch.alive" else (os.path.join(d, name + ".new"),)):
                if not os.path.lexists(path):
                    with open(path, "wb") as fh:
                        fh.write(b"{}")


def half_note(lab):
    """A note about a login that the sender had begun to write (its scratch name): a removal takes it too.
    Made right before the run: a sender with break-in alerts on tidies one that is older than a minute."""
    if os.path.isdir(lab.path(LOGINS)):
        with open(lab.path(LOGINS + "/0.new"), "wb") as fh:
            fh.write(b"q 1 root\n")
        return True
    return False


# --------------------------------------------------------------------- a12
@group
def a12_breakin_values(ctx):
    """Break-in alerts: R08-9, R08-10 and the shape of every new value, refused before anything is read"""
    lab = Lab(ctx, "bk-values")
    before = snap(lab.root)
    base = bk(ctx)

    def refused(what, extra, texts):
        v = dict(base)
        v.update(extra)
        r = lab.play(v)
        texts = [texts] if isinstance(texts, str) else texts
        check(WHO, "a12 " + what, r.rc != 0 and all(r.has(t) for t in texts) and r.has(NOTHING) and r.out is None,
              "rc %s: %s" % (r.rc, r.n[-500:]))

    refused("R08-9: detection_breakin: true with detection_enabled: false", {"detection_enabled": False},
            ["[R08-9] detection_breakin is true for localhost, but detection_enabled is false",
             "Set detection_enabled: true, or set detection_breakin: false"])
    refused("R08-9: also together with -e detection_remove=true, and it says what to set", {"detection_enabled": False, "detection_remove": True},
            ["[R08-9]", "To take everything out with -e detection_remove=true, set detection_breakin: false as well"])
    refused("R08-10: detection_breakin_remove together with detection_breakin: true", {"detection_breakin_remove": True},
            ["[R08-10] detection_breakin_remove and detection_breakin are both true for localhost",
             "set detection_breakin: false in host_vars and run once with -e detection_breakin_remove=true"])
    refused("R08-10: detection_breakin_remove with detection_enabled: false (it must leave login alerts working)",
            {"detection_enabled": False, "detection_breakin": False, "detection_breakin_remove": True},
            ["[R08-10] detection_breakin_remove is set for localhost, but detection_enabled is false",
             "To take everything out, login alerts too, use -e detection_remove=true instead"])
    for name in ("detection_breakin", "detection_breakin_commands", "detection_breakin_recon", "detection_breakin_remove"):
        refused("%s: maybe" % name, {name: "maybe"}, ["%s (maybe)" % name, "must each be true or false"])
    days = "detection_breakin_learning_days must be a whole number from 1 to 30"
    for bad in (0, 31, "a week", 7.5, -3):
        refused("a learning time of %r" % (bad,), {"detection_breakin_learning_days": bad}, days)
    refused("the left-out services as one string", {"detection_breakin_ignore_units": "backup-job.service"},
            "detection_breakin_ignore_units must be a list of unit names")
    refused("left-out services that are not unit names: every bad item is named in one message",
            {"detection_breakin_ignore_units": ["ok.service", "two words.service", "a/b.service", "x" * 129, 7, "semi;colon", "new\nline"]},
            ["detection_breakin_ignore_units item 2 is not a unit name", "item 3 is not a unit name", "item 4 is not a unit name",
             "item 5 is not a unit name", "item 6 is not a unit name", "item 7 is not a unit name"])
    refused("more than 64 left-out services", {"detection_breakin_ignore_units": ["u%d.service" % i for i in range(65)]},
            "detection_breakin_ignore_units holds more than 64 names")
    refused("several bad values at once: all of them are said",
            {"detection_breakin_learning_days": 99, "detection_breakin_ignore_units": {"a": 1}, "detection_heartbeat_time": "9"},
            [days, "detection_breakin_ignore_units must be a list of unit names", "detection_heartbeat_time must be a quoted time"])
    eq(WHO, "a12 the lab tree is unchanged after all of them, and the kernel probe was never asked",
       (diff(before, snap(lab.root)), lab.probes()), ([], 0))
    eq(WHO, "a12 no message was sent", ctx.sink.new(), [])
    r = lab.play(bk(ctx, detection_breakin_learning_days=30, detection_breakin_commands="no", detection_breakin_recon=0,
                    detection_breakin_ignore_units=["backup-job.service", "my-*.service", "ci?.service", "getty@tty1.service", "a:b.scope"]),
                 args=["-e", "autosec_plan_only=true"])
    check(WHO, "a12 the widest values that are allowed pass, and the plan shows them",
          r.rc == 0 and r.has("%s/etc/auto-sec/breakin.conf (0600): learning time 30 days; commands in messages: program paths only; "
                              "a message when a login looks around: no; services left out: backup-job.service, my-*.service, ci?.service, "
                              "getty@tty1.service, a:b.scope" % lab.root), (r.rc, r.n[-900:]))
    r = lab.play(dict(OFF_BK, detection_breakin_remove=True))
    check(WHO, "a12 -e detection_breakin_remove=true next to -e detection_remove=true is no refusal (everything goes anyway)",
          r.rc == 0 and not r.has("[R08-10]") and r.has("removal: nothing of auto_sec's detection is on this server"), (r.rc, r.n[-400:]))


# --------------------------------------------------------------------- a13
@group
def a13_breakin_plan(ctx):
    """Break-in alerts: the plan of a first install, the plan id, and the kernel probe (R08-8)"""
    lab = Lab(ctx, "bk-plan")
    L = lab.root
    before = snap(L)
    v = on(ctx, detection_breakin=True)
    r = lab.play(v, args=["-e", "autosec_plan_only=true"])
    eq(WHO, "a13 plan only: the run passes", r.rc, 0)
    conf_line = ("write: %s/etc/auto-sec/breakin.conf (0600): learning time 7 days; commands in messages: shown with passwords hidden; "
                 "a message when a login looks around: yes; services left out: none" % L)
    lines = [
        "08 detection: write: folders, root only (0700): %s/etc/auto-sec, %s/var/spool/auto-sec, %s/var/spool/auto-sec/events, "
        "%s/var/lib/auto-sec/detect, %s/var/lib/auto-sec/breakin" % (L, L, L, L, L),
        "write: %s/usr/local/sbin/auto-sec-detect" % L,
        "write: %s/usr/local/sbin/auto-sec-breakin" % L,
        "daily message at 09:00 server time; login hook and journal reader; break-in alerts: on; buttons: off; TEST MODE: messages go to %s" % ctx.sink.api,
        conf_line + "; TEST MODE: the command auto-sec-breakin arm can end the learning time",
        "write: %s/etc/systemd/system/%s" % (L, BK_UNIT),
        "start: auto-sec-alert.service: the sender (start at boot) (start)",
        "start: %s: the break-in watcher (start at boot) (start)" % BK_UNIT,
        "network-call: from now on, from the server to api.telegram.org: a message at every login that is not quiet, one a day at 09:00, "
        "and one when detection stops or has a problem",
        BK_NOW % ("when a login looks around, ", "7 days"),
        "network-call: one test message now, from the server to api.telegram.org",
        "server: 18 files, 0 packages, 6 services (re)started, 0 firewall rules, 3 outside service(s) called",
        "plan only: nothing changes in this run",
    ]
    eq(WHO, "a13 every line of the plan for the break-in part: the folder, 3 files, the unit, what will be sent, the totals",
       [ln for ln in lines if not r.has(ln)], [])
    check(WHO, "a13 the note under the plan says what break-in alerts cannot do (N08-9)",
          r.has("[N08-9] break-in alerts only tell you. They stop no program and block nothing. They notice a break-in after its first "
                "command, not before, and whoever is root on the server can switch them off.") and not r.has("[N08-10]"), r.n[-900:])
    eq(WHO, "a13 what the preflight planned, and the report's break-in line",
       (r.out["apply"], r.out["plan"]["breakin"], r.out["plan"]["bk_fresh"], len(r.out["plan"]["write"]), r.out["plan"]["reload"],
        r.out["bk_report"], r.out["plan"]["bk_rm"]),
       (True, True, True, 14, False, "not installed yet: this run installs them", {"files": [], "links": [], "dirs": [], "stop": []}))
    eq(WHO, "a13 the lab tree is unchanged, nothing was started, no message was sent, and the kernel was asked once",
       (diff(before, snap(L)), lab.calls(), ctx.sink.new(), lab.probes()), ([], [], [], 1))
    pid = r.plan_id()
    # The plan as an operator gets it (no test switch). Its id does not hold
    # the sink's port, so run.sh can compare it between ansible-core versions.
    plain = {k: val for k, val in v.items() if k not in ("autosec_ci", "autosec_ci_detect_api")}
    plain.update(detection_breakin_ignore_units=["backup-job.service", "my-*.service"], detection_breakin_learning_days=10)
    rp = lab.play(plain, args=["-e", "autosec_plan_only=true"], ci=False)
    check(WHO, "a13 the plan as an operator gets it (no test switch): the same lines without TEST MODE",
          rp.rc == 0 and not rp.has("TEST MODE") and bool(rp.plan_id()) and rp.plan_id() != pid
          and rp.has("learning time 10 days; commands in messages: shown with passwords hidden; a message when a login looks around: yes; "
                     "services left out: backup-job.service, my-*.service") and rp.has(BK_NOW % ("when a login looks around, ", "10 days")),
          (rp.rc, rp.n[-900:]))
    info(WHO, "plan id a13 = %s" % rp.plan_id())
    r2 = lab.play(dict(v, detection_breakin_learning_days=1, detection_breakin_recon=False), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a13 one day of learning and no 'a login looks around' alert: the plan says exactly that, under another id",
          r2.rc == 0 and r2.plan_id() not in ("", pid) and r2.has("learning time 1 day; ") and r2.has("a message when a login looks around: no")
          and r2.has(BK_NOW % ("", "1 day")) and not r2.has("when a login looks around,"), (r2.rc, r2.plan_id(), r2.n[-900:]))
    r3 = lab.play(v, args=["--check"])
    check(WHO, "a13 --check: passes, says what the real run does, changes nothing; the same plan has the same id again",
          r3.rc == 0 and r3.has("Check mode: the real run writes") and r3.has("%s/usr/local/sbin/auto-sec-breakin" % L)
          and r3.has(BK_UNIT) and diff(before, snap(L)) == [] and lab.calls() == [] and ctx.sink.new() == []
          and bool(pid) and r3.plan_id() == pid, (r3.rc, pid, r3.plan_id(), diff(before, snap(L)), r3.n[-500:]))
    lab.probes()
    r4 = lab.play(v, args=["--check"], env={"LAB_PROBE": "old"})
    check(WHO, "a13 R08-8: the probe's answer without the field audit (as before 0.10) still counts as a yes",
          r4.rc == 0 and r4.has("Check mode: the real run writes") and diff(before, snap(L)) == [], (r4.rc, r4.n[-500:]))
    lab.probes()

    # R08-8: the kernel says no, or the probe's answer is not one
    jv = bk(ctx)
    head = "[R08-8] The kernel of localhost does not let auto_sec watch program starts ("

    def refused(what, mode, texts, drop=()):
        r = lab.play(jv, env={"LAB_PROBE": mode} if mode else None, drop=drop)
        ok = r.rc != 0 and all(r.has(t) for t in texts) and r.has(NOTHING) and r.has("Set detection_breakin: false on this server")
        check(WHO, "a13 R08-8: " + what, ok, "rc %s: %s" % (r.rc, r.n[-700:]))
        return r

    refused("a kernel without fanotify: refused, with the probe's reason", "no", [head + "fanotify: ENOSYS (this kernel does not have it))"])
    eq(WHO, "a13 ... and the lab tree is unchanged (the scratch copy is gone again), nothing was started or sent",
       (diff(before, snap(L)), lab.calls(), ctx.sink.new(), lab.probes()), ([], [], [], 1))
    if os.geteuid() != 0:
        # The lab has no root, so its own kernel refuses the real probe. Without the
        # lab's stand-in the role's own default counts: it runs the scratch copy of
        # the real auto-sec-breakin, exactly as on a server.
        refused("the REAL probe (the scratch copy of auto-sec-breakin) in this lab without root: the kernel refuses, and the run says why",
                "", [head + "fanotify"], drop=("_det_breakin_probe",))
        eq(WHO, "a13 ... the lab's stand-in was not asked, and the scratch copy is gone again", (lab.probes(), diff(before, snap(L))), (0, []))
    r = refused("a reason made of braces is shown as text, never run as a template", "braces",
                [head + "?? 7 * 7 ?? and ?% raw %?)"])
    check(WHO, "a13 ... no brace of it is in the output", "{{ 7" not in r.log and "49 and" not in r.log)
    for mode, what in (("short", "a JSON line without the probe's fields"), ("twice", "a line that says no and then yes"),
                       ("rc", "a yes line from a probe that failed (exit 1)")):
        refused(what + " counts as no answer", mode, [head + "the probe gave no usable answer, exit code %d)" % (1 if mode == "rc" else 0)])
    eq(WHO, "a13 after all refusals the lab tree is unchanged", diff(before, snap(L)), [])


# --------------------------------------------------------------------- a14
@group
def a14_breakin_install(ctx):
    """Break-in alerts: the install into the lab, a second run, changes, the status in the plan and the report, false removes nothing"""
    lab = Lab(ctx, "bk")
    L = lab.root
    v = bk(ctx)
    r = lab.play(v)
    if not eq(WHO, "a14 the install with break-in alerts passes", r.rc, 0):
        info(WHO, "log: " + r.n[-2500:])
        return
    rels = [BK_BIN, BK_CONF, BK_UNIT_FILE, BK_DIR]
    eq(WHO, "a14 the program (0700), its settings (0600), its unit (0644) and its own folder (0700) are there",
       {rel: (stat.S_IMODE(os.lstat(lab.path(rel)).st_mode) if os.path.exists(lab.path(rel)) else None) for rel in rels},
       {BK_BIN: 0o700, BK_CONF: 0o600, BK_UNIT_FILE: 0o644, BK_DIR: 0o700})
    eq(WHO, "a14 the program and the unit are byte for byte the role's files",
       [n for n, src in ((BK_BIN, "auto-sec-breakin"), (BK_UNIT_FILE, BK_UNIT)) if sha(lab.path(n)) != sha(os.path.join(pam.FILES, src))], [])
    eq(WHO, "a14 a link starts the watcher at boot (no systemctl enable)",
       os.readlink(lab.path(BK_LINK)) if os.path.islink(lab.path(BK_LINK)) else None, lab.path(BK_UNIT_FILE))
    eq(WHO, "a14 systemd was asked to start the five units and then the watcher, and nothing else (no daemon-reload for new unit files)",
       lab.calls(), ["start " + u for u in UNITS + [BK_UNIT]])
    started = lab.marks()
    check(WHO, "a14 ... each of them while the mark of a running auto_sec run was fresh (no 'the watcher was stopped' during a run)",
          [(verb, u) for verb, u, _age in started] == [("start", u) for u in UNITS + [BK_UNIT]]
          and all(age is not None and age < 300 for _v, _u, age in started), started)
    eq(WHO, "a14 the watcher's settings hold your values, and their first line is auto_sec's header",
       (lab.conf("breakin.conf", "breakin"), read(lab.path(BK_CONF)).split("\n")[0]),
       ({"learning_days": "7", "show_commands": "true", "recon": "true", "ignore_units": "", "test_mode": "true"},
        "# Written by auto_sec (role 08). auto_sec changes this file only while this line is first."))
    breakin.ROOT = L
    try:
        got = breakin.load_conf()
    finally:
        breakin.ROOT = ""
    eq(WHO, "a14 the real auto-sec-breakin reads those settings without a complaint",
       (got["present"], got["odd"], got["learning_days"], got["show_commands"], got["recon"], got["ignore_units"], got["test_mode"]),
       (True, [], 7, True, True, [], True))
    eq(WHO, "a14 the sender's settings say breakin = true", lab.conf("detect.conf", "detect").get("breakin"), "true")
    st, bst = lab.status(), lab.bk_status()
    eq(WHO, "a14 the installed watcher answers 'on', and the installed sender watches it: login alerts on, the watcher on, no problem",
       (bst.get("verdict"), st.get("verdict"), st.get("breakin_verdict"), st.get("problems")), ("on", "on", "on", []))
    eq(WHO, "a14 the status after the run, for the report",
       (r.after["bk_status"]["verdict"], r.after["bk_report"], r.after["status"]["verdict"]),
       ("on", "break-in alerts: on, the watcher has just started", "on"))
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a14 one test message went out, and nothing else", len(msgs) == 1 and msgs[0].startswith("auto_sec test "), msgs)
    mark = lab.path("run/auto-sec/detect-planned")
    age = time.time() - os.stat(mark).st_mtime if os.path.exists(mark) else -1
    check(WHO, "a14 the mark that keeps stop messages quiet during a run is set to run out 20 s after the run", 860 < age < 1100, age)
    eq(WHO, "a14 the kernel was asked once, by the preflight", lab.probes(), 1)
    timer(ctx, lab, "a14")

    # a second run
    skip = ("var/lib/auto-sec/detect", "var/spool/auto-sec/events", BK_DIR)
    installed = snap(L, skip=skip)
    lab.calls()
    r = lab.play(v)
    check(WHO, "a14 the second run: no change, and the plan shows both status lines",
          r.rc == 0 and r.has("08 detection: no change") and r.has("08 detection: break-in alerts: on, the watcher has just started")
          and bool(re.search(r"08 detection: detection: on, last alive message ", r.n)) and r.out["plan_08"] == [] and r.out["apply"] is False
          and r.has("TEST MODE: `auto-sec-breakin arm` can end the learning time on this server"), (r.rc, r.n[-1200:]))
    eq(WHO, "a14 the second run wrote nothing, started nothing, sent nothing",
       (diff(installed, snap(L, skip=skip)), lab.calls(), ctx.sink.new()), ([], [], []))
    # The line `test_mode = true` is in the watcher's settings only because this lab
    # uses auto_sec's own test switch. Without the switch (plan only: nothing is
    # sent) both settings files differ from what is installed, and no line of the
    # plan says TEST MODE.
    plain = {k: val for k, val in v.items() if k not in ("autosec_ci", "autosec_ci_detect_api")}
    r = lab.play(plain, args=["-e", "autosec_plan_only=true"], ci=False)
    check(WHO, "a14 without auto_sec's own test switch the watcher's settings would be written again, without the test line",
          r.rc == 0 and r.has('replace: %s/etc/auto-sec/breakin.conf (0600): learning time 7 days; commands in messages: shown with passwords '
                              'hidden; a message when a login looks around: yes; services left out: none"' % L)
          and r.has("restart: %s: the break-in watcher (restart)" % BK_UNIT) and not r.has("TEST MODE: the command auto-sec-breakin arm")
          and not r.has("TEST MODE: messages go to http") and diff(installed, snap(L, skip=skip)) == [] and lab.calls() == [],
          (r.rc, r.n[-900:]))

    # what a running watcher says, in the plan's notes and for the report
    quiet = ["2026-12-03 14:02 UTC: A service was changed: /etc/systemd/system/x.service",
             "2026-12-03 14:03 UTC: A new scheduled job: /etc/cron.d/{{ 7 * 7 }} `id` \x1b[31m",
             "2026-12-03 14:04 UTC: " + "long " * 80] + ["2026-12-03 15:%02d UTC: A new timer: /etc/systemd/system/t%d.timer" % (i, i)
                                                          for i in range(30)]
    services = {"svc%02d.service" % i: {"/usr/bin/p%d" % j: 1 for j in range(1 + i % 3)} for i in range(45)}
    services["aaa-many.service"] = {"/usr/bin/tool%02d" % j: 1 for j in range(20)}
    services["aab-{{ 6 * 7 }}`x`.service"] = {"/tmp/{% raw %}\x07": 1}
    watcher_files(lab, quiet=quiet, services=services)
    r = lab.play(v, args=["-e", "autosec_plan_only=true"])

    def n11_of(res):
        """The N08-11 note of a run and the lines listed under it."""
        notes = (res.out or {}).get("notes", [])
        head = [n for n in notes if n.startswith("[N08-11]")]
        at = notes.index(head[0]) + 1 if head else 0
        return head, [n for n in notes[at:at + 25] if n.startswith("- ")] if head else []

    check(WHO, "a14 the plan shows the watcher's own line: learning until <time>, and what it knows",
          r.rc == 0 and bool(re.search(r"08 detection: break-in alerts: learning until 20\d\d-\d\d-\d\d \d\d:\d\d UTC "
                                       r"\(111 programs of 47 services known\)", r.n)), (r.rc, r.n[-900:]))
    n11, listed = n11_of(r)
    check(WHO, "a14 N08-11: the watched places that changed while auto_sec itself was at work are listed in the notes, 20 at most",
          len(n11) == 1 and n11[0].endswith("No alert went out for them at that moment; one message lists them afterwards. The last 20:")
          and len(listed) == 20 and all(n.startswith("- 2026-12-03 ") for n in listed) and listed[0] == "- " + quiet[0],
          (n11, listed[:3]))
    check(WHO, "a14 ... each line as the real auto-sec-breakin cleans it: no brace, no control character, 200 characters at most",
          listed[1:2] == ["- 2026-12-03 14:03 UTC: A new scheduled job: /etc/cron.d/(( 7 * 7 )) `id` ?[31m"]
          and all(len(n) <= 202 and re.fullmatch(r"[ -z|~]*", n) for n in listed), listed[:4])
    learned = r.out["bk_learned"]
    check(WHO, "a14 for the report: what the watcher learned, 40 services at most with 12 programs each, and how many more there are",
          len(learned) == 41 and learned[0] == "aaa-many.service: " + ", ".join("/usr/bin/tool%02d" % j for j in range(12)) + " ... and 8 more"
          and learned[1] == "aab-(( 6 * 7 ))`x`.service: /tmp/(% raw %)?" and learned[2] == "svc00.service: /usr/bin/p0"
          and learned[-1] == "... and 7 more services; the full list: sudo auto-sec-breakin learned"
          and all(re.fullmatch(r"[ -z|~]*", ln) for ln in learned), (len(learned), learned[:3], learned[-1:]))
    eq(WHO, "a14 for the report: the same list of changed places", r.out["bk_quiet"], [n[2:] for n in listed])
    check(WHO, "a14 the report's break-in line is the watcher's own line", r.out["bk_report"].startswith("break-in alerts: learning until 20"),
          r.out["bk_report"])

    # The program on the server is not trusted: whoever is root there can change it. An
    # auto-sec-breakin that answers with braces, control characters, other types and far
    # too much: role 08 cuts and cleans every value itself before it shows one.
    hostile = os.path.join(lab.base, "hostile")
    pam.write(hostile, "#!/bin/sh\n# (lab) stands for an auto-sec-breakin that someone with root changed\ncat \"$0.$1\"\n", 0o755)
    pam.write(hostile + ".status", json.dumps({
        "verdict": "on", "line": "break-in alerts: {{ 7 * 7 }} {% raw %} \x1b[31m`id` " + "x" * 600, "mode": "armed; rm -rf /",
        "test_mode": "certainly", "quiet_changes": ["{{ 7 * 7 }} \x07", 7, ["a", "b"], {"c": 1}, "y" * 900]
        + ["change %d" % i for i in range(40)]}) + "\n")
    pam.write(hostile + ".learned", json.dumps({
        "services": [{"unit": "{{ 7 * 7 }}.service", "programs": ["/bin/{{ lookup('pipe', 'id') }}", 5, {"a": 1}, "`id`\x1b"], "more": "many"},
                     "not a service", {"unit": 7, "programs": ["/bin/x"]}, {"unit": "b.service", "programs": "not a list", "more": -5},
                     {"unit": "u" * 500 + ".service", "programs": ["/p" * 400], "more": 3}]
        + [{"unit": "s%03d.service" % i, "programs": ["/usr/bin/a"], "more": 0} for i in range(60)], "more_services": 1000}) + "\n")
    r = lab.play(dict(v, _det_breakin_cmd=[hostile]), args=["-e", "autosec_plan_only=true"])
    n11, listed = n11_of(r)
    line = r.out["bk_status"]["line"] if r.out else ""
    check(WHO, "a14 a changed auto-sec-breakin: its status line is shown cut to 300 characters, without braces or control characters",
          r.rc == 0 and line.startswith("break-in alerts: ?? 7 * 7 ?? ?% raw %? ?[31m`id`") and len(line) <= 303
          and r.out["bk_status"]["mode"] == "" and "{{ 7" not in r.log and "49" not in line
          and r.has("08 detection: break-in alerts: ?? 7 * 7 ?? ?% raw %? ?[31m`id`"), (r.rc, line[:120], r.n[-400:]))
    check(WHO, "a14 ... of its list of changed places only texts are taken, 20 at most, each cut and cleaned",
          len(listed) == 20 and listed[0] == "- ?? 7 * 7 ?? ?" and len(listed[1]) <= 205 and listed[1].startswith("- yyyy")
          and listed[2] == "- change 0" and r.out["bk_quiet"] == [n[2:] for n in listed], (listed[:3], len(listed)))
    learned = r.out["bk_learned"]
    check(WHO, "a14 ... of what it says it learned: 40 services at most, only texts, each cut and cleaned, and no number of its own is trusted "
               "for more than a count",
          len(learned) == 41 and learned[0] == "?? 7 * 7 ??.service: /bin/?? lookup('pipe', 'id') ??, `id`?" and learned[1] == "b.service: "
          and learned[2].startswith("uuuu") and len(learned[2]) < 300 and learned[2].endswith(" ... and 3 more")
          and learned[-1] == "... and 1023 more services; the full list: sudo auto-sec-breakin learned"
          and all(re.fullmatch(r"[ -z|~]*", ln) for ln in learned), (len(learned), learned[:3], learned[-1:]))

    # a changed setting
    lab.calls()
    r = lab.play(dict(v, detection_breakin_learning_days=14, detection_breakin_ignore_units=["backup-job.service", "my-*.service"]))
    check(WHO, "a14 a longer learning time and two left-out services: the plan replaces the watcher's settings and restarts the watcher alone",
          r.rc == 0 and r.has("08 detection: replace: %s/etc/auto-sec/breakin.conf (0600): learning time 14 days; " % L)
          and r.has("services left out: backup-job.service, my-*.service")
          and r.has("restart: %s: the break-in watcher (restart)" % BK_UNIT) and not r.has("restart: auto-sec-alert.service")
          and not r.has("daemon-reload: systemd") and not r.has("from now on"), (r.rc, r.n[-900:]))
    eq(WHO, "a14 ... systemd restarted the watcher, nothing else", lab.calls(), ["restart " + BK_UNIT])
    again = lab.marks()
    check(WHO, "a14 ... and the mark was set for it: a change of the watcher's settings alone also keeps the stop message quiet",
          [(verb, u) for verb, u, _age in again] == [("restart", BK_UNIT)] and again[0][2] is not None and again[0][2] < 300, again)
    eq(WHO, "a14 ... the settings file holds the new values",
       {k: val for k, val in lab.conf("breakin.conf", "breakin").items() if k in ("learning_days", "ignore_units")},
       {"learning_days": "14", "ignore_units": "backup-job.service my-*.service"})
    eq(WHO, "a14 ... a test message went out, and no 'the watcher was stopped' message", [t[:13] for t in ctx.sink.new(wait=5)], ["auto_sec test"])
    v = dict(v, detection_breakin_learning_days=14, detection_breakin_ignore_units=["backup-job.service", "my-*.service"],
             detection_test_alert=False)

    # dead
    os.remove(os.path.join(lab.sd, "unit." + BK_UNIT))
    old = time.time() - 3600
    os.utime(lab.path(BK_DIR + "/watch.alive"), (old, old))
    r = lab.play(v, args=["-e", "autosec_plan_only=true"])
    check(WHO, "a14 the watcher is gone: the plan says 'break-in alerts: DEAD since <time>' (W08-2) and plans to start it; login alerts stay on",
          r.rc == 0 and bool(re.search(r"\[W08-2\] WARNING: break-in alerts: DEAD since 20\d\d-\d\d-\d\d \d\d:\d\d:\d\d UTC "
                                       r"\(the break-in watcher is not running", r.n))
          and r.has("Break-in alerts may not reach you. On the server: sudo auto-sec-breakin status")
          and r.has("08 detection: start: %s: the break-in watcher (start)" % BK_UNIT) and r.out["bk_status"]["verdict"] == "dead"
          and r.out["status"]["verdict"] == "on" and r.out["bk_report"].startswith("break-in alerts: DEAD since 20"),
          (r.rc, r.out and r.out["bk_report"], r.n[-900:]))
    run_out(lab)
    lab.detect("check")
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a14 the independent checker says so in the chat by itself", len(msgs) == 1
          and msgs[0].startswith("auto_sec detection problem: localhost") and "the break-in watcher is not running" in msgs[0], msgs)
    r = lab.play(v)
    check(WHO, "a14 the next run starts it again: the watcher answers 'on'",
          r.rc == 0 and r.after["bk_status"]["verdict"] == "on" and lab.calls() == ["start " + BK_UNIT], (r.rc, r.after, r.n[-600:]))
    run_out(lab)
    lab.detect("check")
    ctx.sink.new(wait=5)

    # false removes nothing
    lab.probes()
    off = dict(v, detection_breakin=False)
    kept = snap(L, skip=skip)
    r = lab.play(off)
    check(WHO, "a14 detection_breakin: false with the watcher installed: no plan line, it stays and keeps working (N08-10)",
          r.rc == 0 and r.has("08 detection: no change") and r.out["plan_08"] == [] and r.out["breakin_on"] is True
          and r.has("[N08-10] detection_breakin is false, but the break-in watcher of an earlier run is on this server. It stays, keeps working "
                    "and is kept up to date (false removes nothing). To take it out, run once with -e detection_breakin_remove=true")
          and not r.has("[N08-9]") and r.out["bk_report"].endswith("; detection_breakin is false, and that removes nothing"),
          (r.rc, r.out and r.out["bk_report"], r.n[-900:]))
    eq(WHO, "a14 ... nothing was written, started or sent, the kernel probe was not asked, and the settings still say breakin = true",
       (diff(kept, snap(L, skip=skip)), lab.calls(), ctx.sink.new(), lab.probes(), lab.conf("detect.conf", "detect").get("breakin")),
       ([], [], [], 0, "true"))
    r = lab.play(dict(off, detection_breakin_learning_days=9))
    check(WHO, "a14 ... and it is kept up to date: another learning time is still written and the watcher restarted",
          r.rc == 0 and r.has("replace: %s/etc/auto-sec/breakin.conf (0600): learning time 9 days; " % L)
          and lab.calls() == ["restart " + BK_UNIT] and lab.conf("breakin.conf", "breakin")["learning_days"] == "9"
          and lab.bk_status().get("verdict") == "on", (r.rc, r.n[-700:]))
    kept = snap(L, skip=skip)
    r = lab.play({"detection_enabled": False})
    check(WHO, "a14 detection_enabled: false as well: nothing is removed either, and the note names both parts (N08-1)",
          r.rc == 0 and r.has("08 detection: no change") and r.has("[N08-1] login alerts of an earlier run stay on this server and keep working")
          and r.has("The break-in watcher of an earlier run stays and keeps working too, and goes with them.") and not r.has("[N08-10]")
          and diff(kept, snap(L, skip=skip)) == [] and lab.calls() == [] and lab.probes() == 0 and lab.bk_status().get("verdict") == "on",
          (r.rc, r.n[-700:]))
    lab.kept = True             # a16 takes the break-in part out of this lab
    ctx.bk_lab = lab


# --------------------------------------------------------------------- a15
@group
def a15_breakin_later(ctx):
    """Break-in alerts added to a server that has login alerts already; M08-7"""
    # A server as 0.7 left it: login alerts, a settings file without the `breakin` key, an older program.
    lab = Lab(ctx, "bk-later")
    L = lab.root
    r = lab.play(on(ctx, detection_login_hook=False, detection_test_alert=False))
    if not eq(WHO, "a15 (lab) login alerts alone are installed first", r.rc, 0):
        info(WHO, "log: " + r.n[-1500:])
        return
    conf = lab.path("etc/auto-sec/detect.conf")
    lines = read(conf).split("\n")
    at = [i for i, ln in enumerate(lines) if ln.startswith("breakin = ")]
    pam.write(conf, "\n".join(lines[:at[0] - 2] + lines[at[0] + 1:]), 0o600)
    with open(lab.path("usr/local/sbin/auto-sec-detect"), "a", encoding="utf-8") as fh:
        fh.write("\n# (lab) an older release of this program\n")
    check(WHO, "a15 (lab) the settings have no `breakin` key and the program differs, as after 0.7; detection is on",
          "breakin" not in read(conf) and lab.status().get("verdict") == "on" and lab.status().get("breakin_verdict") == "off", lab.status())
    lab.calls()
    v = bk(ctx, detection_test_alert=False)
    before = snap(L)
    r = lab.play(v, args=["-e", "autosec_plan_only=true"])
    lines = [
        "08 detection: write: folders, root only (0700): %s/var/lib/auto-sec/breakin" % L,
        "replace: %s/usr/local/sbin/auto-sec-detect" % L,
        "write: %s/usr/local/sbin/auto-sec-breakin" % L,
        "replace: %s/etc/auto-sec/detect.conf (0600): " % L,
        "journal reader only; break-in alerts: on; buttons: off; TEST MODE",
        "write: %s/etc/auto-sec/breakin.conf (0600): learning time 7 days; " % L,
        "write: %s/etc/systemd/system/%s" % (L, BK_UNIT),
        "restart: auto-sec-alert.service: the sender (restart)",
        "restart: auto-sec-login-watch.service: the journal reader (restart)",
        "start: %s: the break-in watcher (start at boot) (start)" % BK_UNIT,
        BK_NOW % ("when a login looks around, ", "7 days"),
        "server: 6 files, 0 packages, 3 services (re)started, 0 firewall rules, 1 outside service(s) called",
    ]
    eq(WHO, "a15 the plan on a server with login alerts: the three new files, the folder, the new unit, the program and the settings "
            "replaced, the two restarts, what will be sent from now on",
       ([ln for ln in lines if not r.has(ln)], r.rc), ([], 0))
    check(WHO, "a15 ... and no PAM line, no daemon-reload (the unit file is new), no second 'a message at every login' line",
          not r.has("pam-auth-update") and not r.has("daemon-reload: systemd") and not r.has("a message at every login that is not quiet")
          and r.out["plan"]["bk_fresh"] is True and r.out["plan"]["fresh"] is False and diff(before, snap(L)) == [] and lab.calls() == [],
          (r.out and r.out["plan"], r.n[-900:]))
    # The watcher does not come up. (With autosec_require_approval the run needs your OK
    # for exactly the plan above: its id.)
    pid = r.plan_id()
    r = lab.play(dict(v, autosec_require_approval=True), args=["-e", "autosec_approve=" + pid], env={"LAB_BREAKIN_DOWN": "1"})
    check(WHO, "a15 the plan id of that plan is your OK for the run that makes it (no R00-4, no R00-5)",
          bool(pid) and r.plan_id() == pid and not r.has("[R00-4]") and not r.has("[R00-5]"), (pid, r.plan_id()))
    check(WHO, "a15 M08-7: the watcher is installed but does not answer as running: the run stops and says where to look",
          r.rc != 0 and r.has("[M08-7] Break-in alerts are installed on localhost, but the watcher does not answer as running: "
                              "break-in alerts: DEAD since it was installed (the break-in watcher is not running (%s: failed))" % BK_UNIT)
          and r.has("Login alerts work. On the server: sudo auto-sec-breakin status; journalctl -u auto-sec-breakin-watch -n 30"),
          (r.rc, r.n[-900:]))
    st = lab.status()
    eq(WHO, "a15 ... login alerts were installed and proven before that: on, and their status names the watcher as the problem",
       (st.get("verdict"), st.get("breakin_verdict"), lab.calls()),
       ("on", "dead", ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "start " + BK_UNIT]))
    r = lab.play(v)
    check(WHO, "a15 the next run starts the watcher: on, and nothing else is written",
          r.rc == 0 and lab.calls() == ["start " + BK_UNIT] and r.after["bk_status"]["verdict"] == "on"
          and not r.has("write: %s/usr/local/sbin/auto-sec-breakin" % L) and lab.status().get("breakin_verdict") == "on"
          and lab.status().get("problems") == [], (r.rc, lab.status(), r.n[-700:]))
    eq(WHO, "a15 no message went out in these runs (detection_test_alert: false, and no stop message during a run)", ctx.sink.new(wait=2), [])
    timer(ctx, lab, "a15")

    # a login with the quiet key: the sender notes it for the watcher
    lab.event(fixture(kind="accepted", method="publickey", user="root", fp=QUIET_FP))
    end = time.monotonic() + 15
    while time.monotonic() < end and not os.path.isdir(lab.path(LOGINS)):
        time.sleep(0.3)
    marks = sorted(os.listdir(lab.path(LOGINS))) if os.path.isdir(lab.path(LOGINS)) else None
    check(WHO, "a15 with breakin = true the real sender keeps a note about a login for the watcher (a quiet one: no message)",
          bool(marks) and all(m.isdigit() for m in marks) and read(lab.path(LOGINS + "/" + marks[0])).startswith("q ")
          and ctx.sink.new(wait=2) == [], marks)
    lab.kept = True             # a16 takes the break-in part out of this lab
    ctx.bk_later = lab


# --------------------------------------------------------------------- a16
@group
def a16_breakin_removal(ctx):
    """Break-in alerts taken out alone (-e detection_breakin_remove=true), and with everything (-e detection_remove=true)"""
    lab = bk_installed(ctx, "bk_later", "bk-rm")
    if lab is None:
        return
    L = lab.root
    watcher_files(lab, every=True)
    timer(ctx, lab, "a16")
    v = bk(ctx, detection_breakin=False, detection_test_alert=False)
    rm = dict(v, detection_breakin_remove=True)

    # refusals first: nothing may change
    before = snap(L, skip=("var/lib/auto-sec/detect/state.json",))
    open(os.path.join(lab.sd, "pending"), "w").close()
    r = lab.play(rm)
    os.remove(os.path.join(lab.sd, "pending"))
    check(WHO, "a16 R08-5: taking the watcher's unit out ends with a daemon-reload, which would load unit edits of yours: refused",
          r.rc != 0 and r.has("[R08-5] localhost has unit edits systemd has not loaded yet: lab-edited.service. Taking the break-in "
                              "watcher's unit out ends with a daemon-reload, which would load them too.") and r.has(NOTHING), (r.rc, r.n[-600:]))
    text = read(lab.path(BK_CONF))
    pam.write(lab.path(BK_CONF), text.split("\n", 1)[1], 0o600)
    r = lab.play(rm)
    check(WHO, "a16 R08-3: the watcher's settings lost auto_sec's header line: nothing of it is removed",
          r.rc != 0 and r.has("[R08-3] %s on localhost is not auto_sec's" % lab.path(BK_CONF)) and r.has(NOTHING), (r.rc, r.n[-600:]))
    pam.write(lab.path(BK_CONF), text, 0o600)
    eq(WHO, "a16 ... after both refusals nothing changed, nothing was stopped, no message was sent",
       (diff(before, snap(L, skip=("var/lib/auto-sec/detect/state.json",))), lab.calls(), ctx.sink.new()), ([], [], []))

    # the plan
    r = lab.play(rm, args=["-e", "autosec_plan_only=true"])
    lines = [
        "08 detection: network-call: one last message, from the server to api.telegram.org: break-in alerts are being taken out "
        "(login alerts stay)",
        "replace: %s/etc/auto-sec/detect.conf (0600): " % L,
        "journal reader only; break-in alerts: off; buttons: off; TEST MODE",
        "restart: auto-sec-alert.service: the sender (restart)",
        "restart: auto-sec-login-watch.service: the journal reader (restart)",
        "stop: " + BK_UNIT,
        "remove: %s/%s (a link)" % (L, BK_LINK),
        "remove: %s/%s" % (L, BK_UNIT_FILE),
        "remove: %s/%s" % (L, BK_CONF),
        "remove: %s/%s" % (L, BK_BIN),
        "remove: the break-in watcher's own files in %s/%s and the sender's notes about each login in %s/%s, then the folders that are "
        "empty: %s/%s, %s/%s" % (L, BK_DIR, L, LOGINS, L, LOGINS, L, BK_DIR),
        "daemon-reload: systemd (the break-in watcher's unit is gone)",
        "server: 1 files, 0 packages, 3 services (re)started, 0 firewall rules, 1 outside service(s) called, 5 removed, 1 unit(s) stopped",
        "08 removal: a file that is not auto_sec's stays, and so does its folder",
    ]
    eq(WHO, "a16 the plan of the removal: the last message, the settings rewritten, the two restarts, the unit stopped, every link, "
            "file and folder that goes, the daemon-reload",
       ([ln for ln in lines if not r.has(ln)], r.rc), ([], 0))
    check(WHO, "a16 ... nothing of PAM, no undo, and the report line says what the run will do",
          not r.has("pam-auth-update") and not r.has("the automatic undo") and not r.has("[N08-10]")
          and r.out["bk_report"] == "being taken out by this run (-e detection_breakin_remove=true)"
          and r.out["plan"]["bk_rm"] == {"files": ["breakin_watch", "breakin_conf", "breakin"], "links": [BK_UNIT],
                                         "dirs": [lab.path(LOGINS), lab.path(BK_DIR)], "stop": [BK_UNIT]},
          (r.out and r.out["plan"], r.n[-600:]))
    eq(WHO, "a16 ... and the plan changed nothing", (diff(before, snap(L, skip=("var/lib/auto-sec/detect/state.json",))), lab.calls(), ctx.sink.new()),
       ([], [], []))
    pid = r.plan_id()
    r = lab.play(rm, args=["--check"])
    check(WHO, "a16 --check: says what the real run takes out, and takes nothing out; the same plan has the same id",
          r.rc == 0 and r.has("takes the break-in alerts out (stops %s, removes %s/%s" % (BK_UNIT, L, BK_UNIT_FILE))
          and diff(before, snap(L, skip=("var/lib/auto-sec/detect/state.json",))) == [] and lab.calls() == [] and ctx.sink.new() == []
          and bool(pid) and r.plan_id() == pid, (r.rc, pid, r.plan_id(), r.n[-700:]))
    r = lab.play(dict(rm, autosec_require_approval=True))
    check(WHO, "a16 with autosec_require_approval the removal needs your OK like any change (R00-4), and nothing is taken out without it",
          r.rc != 0 and r.has("[R00-4]") and r.plan_id() == pid and diff(before, snap(L, skip=("var/lib/auto-sec/detect/state.json",))) == []
          and lab.calls() == [] and ctx.sink.new() == [], (r.rc, r.plan_id(), r.n[-500:]))

    # a file of yours in the watcher's folder stays, and the run says so
    pam.write(lab.path(BK_DIR + "/notes-of-mine.txt"), "mine\n")
    with open(os.path.join(ctx.sink.dir, "mode"), "w", encoding="ascii") as fh:
        fh.write("500 2\n")                     # Telegram cannot be reached for the two tries of the last message
    lab.marks()
    half = half_note(lab)
    r = lab.play(dict(rm, autosec_require_approval=True), args=["-e", "autosec_approve=" + pid])
    check(WHO, "a16 the last message cannot be sent: the run says so and goes on, like the removal of everything",
          r.has('WARNING: the message "break-in alerts are being taken out" could not be sent from localhost. The removal goes on.'), r.n[-900:])
    check(WHO, "a16 a file of yours in the watcher's folder: it stays, its folder stays, and the run stops and names the folder",
          r.rc != 0 and r.has("After the removal of the break-in alerts, these are still on localhost: %s/%s" % (L, BK_DIR))
          and r.has("left %s/%s" % (L, BK_DIR)) and r.has("Login alerts are not touched by this")
          and bk_things(lab) == [BK_DIR, BK_DIR + "/notes-of-mine.txt"], (r.rc, bk_things(lab), r.n[-900:]))
    check(WHO, "a16 ... every file the real watcher's source names for its folder went (each with its .new), and a note about a login "
               "that the sender had only begun to write: the removal list of the role knows them all",
          half and bk_things(lab) == [BK_DIR, BK_DIR + "/notes-of-mine.txt"], (half, watcher_names(), bk_things(lab)))
    eq(WHO, "a16 ... the watcher was stopped after the sender had its new settings, then systemd was told",
       lab.calls(), ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "stop " + BK_UNIT, "daemon-reload",
                     "reset-failed " + BK_UNIT])
    stopped = lab.marks()
    check(WHO, "a16 ... all of it while the mark of a running auto_sec run was fresh: the stopped watcher sends no 'the watcher was stopped'",
          [(verb, u) for verb, u, _age in stopped] == [("restart", "auto-sec-alert.service"), ("restart", "auto-sec-login-watch.service"),
                                                       ("stop", BK_UNIT)] and all(age is not None and age < 300 for _v, _u, age in stopped),
          stopped)
    os.remove(lab.path(BK_DIR + "/notes-of-mine.txt"))
    ctx.sink.new(wait=2)
    r = lab.play(rm)
    check(WHO, "a16 the next removal run takes the empty folder out and has nothing else to do",
          r.rc == 0 and r.has("remove: the break-in watcher's own files in %s/%s, then the folders that are empty: %s/%s" % (L, BK_DIR, L, BK_DIR))
          and not r.has("network-call: one last message") and not r.has("stop: " + BK_UNIT) and bk_things(lab) == [] and lab.calls() == [],
          (r.rc, bk_things(lab), r.n[-900:]))
    st = lab.status()
    eq(WHO, "a16 login alerts stay and work: on, no problem, and the settings say breakin = false",
       (st.get("verdict"), st.get("breakin_verdict"), st.get("problems"), lab.conf("detect.conf", "detect").get("breakin"),
        r.after["bk_report"], r.after["status"]["verdict"]),
       ("on", "off", [], "false", "taken out by this run (-e detection_breakin_remove=true)", "on"))
    lab.event(fixture(kind="accepted", method="password", user="root"))
    msgs = ctx.sink.new(wait=15)
    check(WHO, "a16 ... a root login with a password still sends its alert, and no note for the watcher is kept any more",
          len(msgs) == 1 and "root logged in over SSH with a PASSWORD" in msgs[0] and not os.path.exists(lab.path(LOGINS)), msgs)
    r = lab.play(rm)
    check(WHO, "a16 a removal run where nothing of the break-in alerts is left: no change, and it says so",
          r.rc == 0 and r.has("08 detection: no change") and r.has("removal: nothing of auto_sec's break-in alerts is on this server")
          and lab.calls() == [] and ctx.sink.new() == [], (r.rc, r.n[-600:]))
    lab.stop()                  # this lab is done

    # the whole removal in one run, on the lab of a14: the messages and their order
    lab = bk_installed(ctx, "bk_lab", "bk-rm2")
    if lab is None:
        return
    L = lab.root
    watcher_files(lab, every=True)
    timer(ctx, lab, "a16, the lab of a14")
    half_note(lab)
    r = lab.play(bk(ctx, detection_breakin=False, detection_breakin_remove=True))
    msgs = ctx.sink.new(wait=8, want=2)
    check(WHO, "a16 the removal in one run passes: first the message that break-in alerts are being taken out, then the test message",
          r.rc == 0 and len(msgs) == 2
          and msgs[0].startswith("auto_sec: break-in alerts are being taken out of localhost by an auto_sec run (-e detection_breakin_remove=true)")
          and "Login alerts stay." in msgs[0] and msgs[1].startswith("auto_sec test "), (r.rc, msgs, r.n[-1200:]))
    eq(WHO, "a16 ... nothing of the break-in part is left: no unit, link, file, folder, and no note about a login",
       (bk_things(lab), lab.calls()),
       ([], ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "stop " + BK_UNIT, "daemon-reload",
             "reset-failed " + BK_UNIT]))
    check(WHO, "a16 ... the result says it, and login alerts are on",
          r.has("Break-in alerts are out of localhost. Login alerts stay and keep working") and lab.status().get("verdict") == "on"
          and lab.status().get("problems") == [], lab.status())
    lab.stop()                  # this lab is done

    # everything at once: -e detection_remove=true on a server with break-in alerts
    lab = Lab(ctx, "bk-all")
    L = lab.root
    pristine = snap(L)
    r = lab.play(bk(ctx, detection_test_alert=False))
    if not eq(WHO, "a16 (lab) an install with break-in alerts", r.rc, 0):
        info(WHO, "log: " + r.n[-1500:])
        return
    watcher_files(lab, every=True)
    quiet_login(ctx, lab)
    r = lab.play(OFF_BK, args=["-e", "autosec_plan_only=true"])
    units = UNITS + [BK_UNIT]
    lines = (["08 detection: network-call: one last message, from the server to api.telegram.org: login alerts are being taken out"]
             + ["stop: " + u for u in units]
             + ["remove: %s/%s (a link)" % (L, BK_LINK), "remove: %s/%s" % (L, BK_UNIT_FILE), "remove: %s/%s" % (L, BK_CONF),
                "remove: %s/%s" % (L, BK_BIN), "remove: %s/usr/local/sbin/auto-sec-detect" % L,
                "remove: auto_sec's own files in %s/var/spool/auto-sec/events, %s/var/lib/auto-sec/detect, %s/%s and %s/%s, then the folders "
                "that are empty: %s/etc/auto-sec, %s/var/spool/auto-sec, %s/var/spool/auto-sec/events, %s/var/lib/auto-sec/detect, %s/%s, %s/%s"
                % (L, L, L, LOGINS, L, BK_DIR, L, L, L, L, L, BK_DIR, L, LOGINS),
                "daemon-reload: systemd (the detection units are gone)",
                "server: 0 files, 0 packages, 1 services (re)started, 0 firewall rules, 1 outside service(s) called, 20 removed, 6 unit(s) stopped"])
    eq(WHO, "a16 the removal of everything, plan only: the watcher's unit, link, files and folders are listed with the rest",
       ([ln for ln in lines if not r.has(ln)], r.rc, r.out and r.out["bk_report"]), ([], 0, "being taken out by this run (-e detection_remove=true)"))
    pid = r.plan_id()
    lab.marks()
    half_note(lab)
    r = lab.play(dict(OFF_BK, autosec_require_approval=True), args=["-e", "autosec_approve=" + pid])
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a16 the removal of everything passes with the id of that plan as your OK, with one last message (login alerts are being "
               "taken out)",
          r.rc == 0 and bool(pid) and r.plan_id() == pid and len(msgs) == 1
          and msgs[0].startswith("auto_sec: login alerts are being taken out of localhost"), (r.rc, pid, r.plan_id(), msgs, r.n[-1200:]))
    stopped = lab.marks()
    check(WHO, "a16 ... every unit was stopped while the mark of a running auto_sec run was fresh",
          sorted(u for verb, u, _age in stopped if verb == "stop") == sorted(units + ["auto-sec-alive.service", "auto-sec-check.service"])
          and all(age is not None and age < 300 for _v, _u, age in stopped), stopped)
    eq(WHO, "a16 ... systemd: the watcher is stopped first, then the others, then daemon-reload, then every stopped unit's failed "
            "mark is forgotten",
       lab.calls(), ["stop " + " ".join(reversed(units)) + " auto-sec-alive.service auto-sec-check.service", "daemon-reload",
                     "reset-failed auto-sec-notify@*.service " + " ".join(reversed(units))
                     + " auto-sec-alive.service auto-sec-check.service"])
    eq(WHO, "a16 ... the lab tree is as it was before the install, but for two empty folders others may share",
       (diff(pristine, snap(L)), r.after["bk_report"], r.after["report"]),
       (["etc/systemd/system/paths.target.wants", "var/lib/auto-sec"], "taken out by this run (-e detection_remove=true)",
        "taken out by this run (-e detection_remove=true)"))

    # the secrets, once more over every run of the suite, with an install of both parts at -vvv --diff
    lab = Lab(ctx, "bk-vvv")
    r = lab.play(bk(ctx), args=["-vvv", "--diff"])
    eq(WHO, "a16 an install with break-in alerts at -vvv --diff passes", r.rc, 0)
    ctx.sink.new(wait=3)
    check(WHO, "a16 the Telegram token is in no output of any run of this suite (%d runs)" % len(ctx.logs),
          all(TOKEN not in log and TOKEN.split(":")[1] not in log for log in ctx.logs))
    check(WHO, "a16 it is in the sender's settings file, and in no file of the break-in part",
          TOKEN in read(lab.path("etc/auto-sec/detect.conf"))
          and [rel for rel, (kind, _m, _h) in snap(lab.root).items() if kind == "file" and rel != "etc/auto-sec/detect.conf"
               and TOKEN.encode() in open(lab.path(rel), "rb").read()] == [])


# ------------------------------------------------------------------- the buttons
BTN_UNIT = "auto-sec-buttons.service"
ACT_PATH = "auto-sec-act.path"
ACT_JOB = "auto-sec-act.service"
ACT_BIN = "usr/local/sbin/auto-sec-act"
BTN_UNIT_FILE = "etc/systemd/system/" + BTN_UNIT
ACT_PATH_FILE = "etc/systemd/system/" + ACT_PATH
ACT_JOB_FILE = "etc/systemd/system/" + ACT_JOB
BTN_LINK = "etc/systemd/system/multi-user.target.wants/" + BTN_UNIT
ACT_LINK = "etc/systemd/system/paths.target.wants/" + ACT_PATH
ORDERS = "var/spool/auto-sec/orders"
LISTEN = "var/lib/auto-sec/detect/listen"
ACTIONS = "var/lib/auto-sec/detect/actions"
ACT_DIR = "var/lib/auto-sec/act"
LOGINS_JSON = "var/lib/auto-sec/detect/logins.json"
BTN_DIRS = [ORDERS, LISTEN, ACTIONS, ACT_DIR]
BTN_FILES = [ACT_BIN, ACT_JOB_FILE, ACT_PATH_FILE, BTN_UNIT_FILE]
OTHER_FP = "SHA256:kYCVg3P00Hi90avKsg7gku5eBXW1oNQSGxCAndEHFOQ"
OWNER, STRANGER = 111111111, 999000999         # made-up numbers of Telegram accounts
BANNED = "203.0.113.77"                        # what the lab's fail2ban-client prints as blocked: no run may show it
# (The seconds are the listener's own: a change of auto-sec-detect must change this line of the plan too.)
BTN_NOW = ("network-call: from now on, from the server to api.telegram.org: the listener asks whether a button was pressed "
           "(one question at a time; Telegram may keep it open for up to %d seconds, then the next one is asked; outgoing only, "
           "no port is opened), answers each press and changes the buttons under that message; and one message says what a "
           "pressed button did" % detect.POLL)
BTN_OFF = "installed, but switched off (the settings say buttons = false): no alert gets a button, and Telegram is not asked for presses"
N12 = ("[N08-12] nobody can press a button yet. telegram_chat_id is not a private chat with the bot (the number of a group or a "
       "channel is below zero), and detection_buttons_users names no account. The buttons are shown, and a press does nothing. To "
       "learn the number of your account, press a button once: Telegram then shows \"This Telegram account may not press ... Its "
       "number is ...\". Put that number into detection_buttons_users and run again.")
N13 = ("[N08-13] fail2ban's jail sshd is not active on this server right now. While that is so, \"Not me\" ends the login and locks "
       "the key, but it does not block the address, and its result message says so. The acting program asks fail2ban again at every "
       "press: once the jail is active, the address is blocked too. If you do not want the address blocked at all, set "
       "detection_buttons_block: false.")
N14 = ("[N08-14] the buttons are on without break-in alerts: only \"Not me\" under a login alert will appear. \"Stop <service>\" and "
       "\"Lock this key\" belong to the break-in alerts (detection_breakin: true).")
N15 = ("[N08-15] one Telegram bot can serve the buttons of one server only. If the token of this bot is also on another server with "
       "the buttons on, the two get in each other's way: a press reaches the wrong server, or none. Give each server with buttons a "
       "bot of its own (BotFather).")
N16 = ("[N08-16] taking the buttons out does not undo what a button did. A key that a button locked stays locked: in the key file "
       "its line is a comment that begins with \"# auto_sec locked this key\". Before this run, `sudo auto-sec-act undo CODE` puts "
       "such a key back (`sudo auto-sec-act list` shows the codes). After it, delete the text in front of the key by hand. An "
       "address that a button blocked stays blocked until fail2ban's ban time is over. A service that a button stopped stays "
       "stopped until you start it.")
N17 = ("[N08-17] detection_buttons is false, but the buttons of an earlier run are on this server. Their files and units stay and "
       "are kept up to date (false removes nothing), and they are switched off: the settings say buttons = false, so no alert gets "
       "a button, the listener asks Telegram nothing, and a press on an old button does nothing. To take them out, run once with "
       "-e detection_buttons_remove=true: the plan then lists every file that goes.")


def btn(ctx, **more):
    """Login alerts (journal reader only: no PAM step) with the buttons. One account may press."""
    v = on(ctx, detection_login_hook=False, detection_buttons=True, detection_buttons_users=[OWNER])
    v.update(more)
    return v


def btn_things(lab):
    """What is in the lab of the buttons: paths (relative), sorted."""
    own = BTN_FILES + [BTN_LINK, ACT_LINK, LOGINS_JSON, LOGINS_JSON + ".new"]
    return sorted(rel for rel in snap(lab.root) if rel in own or any(rel == d or rel.startswith(d + "/") for d in BTN_DIRS))


def listener_said(lab):
    """The listener's own state file in the lab."""
    try:
        return json.loads(read(lab.path(LISTEN + "/state.json")))
    except (OSError, ValueError):
        return {}


def heard(lab, since, wait=20.0):
    """Wait until the lab's listener got an answer from (the fake) Telegram after `since`. Returns that time, or 0."""
    end = time.monotonic() + wait
    while True:
        got = listener_said(lab).get("last_ok") or 0
        if got > since or time.monotonic() > end:
            return got if got > since else 0
        time.sleep(0.3)


def sink_lines(ctx, name):
    """The lines of one of the fake Telegram's own files (polls, calls), as objects."""
    try:
        return [json.loads(ln) for ln in read(os.path.join(ctx.sink.dir, name)).split("\n") if ln.strip()]
    except OSError:
        return []


def press(ctx, uid, who, mid, data):
    """A press of a button, as Telegram hands it to a listener that asks: one more line for the fake Telegram to give out."""
    upd = {"update_id": uid, "callback_query": {"id": "q%d" % uid, "from": {"id": who, "first_name": "Lab"},
                                                 "message": {"message_id": mid, "chat": {"id": -100123}}, "data": data}}
    with open(os.path.join(ctx.sink.dir, "updates"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(upd) + "\n")


def answered(ctx, qid, wait=15.0):
    """The short text the listener sent back for one press (answerCallbackQuery), or None."""
    end = time.monotonic() + wait
    while True:
        got = [c for c in sink_lines(ctx, "calls") if c.get("method") == "answerCallbackQuery" and c.get("callback_query_id") == qid]
        if got or time.monotonic() > end:
            return got[-1].get("text") if got else None
        time.sleep(0.3)


def button_files(lab, order=True):
    """What the three programs keep in the folders of the buttons, by every name they use (spec 7.2): the role's
    removal must know each one. No acting program runs in the lab, so its files are made here.
    order=False: without an order that waits. A removal waits half a minute for the acting program to take one,
    and in the lab none ever does."""
    code = "0123456789abcdef" * 2
    made = []
    for rel, names in ((ORDERS, ["o.lab1.ord", ".tmp.lab1"] if order else [".tmp.lab1"]),
                       (LISTEN, ["state.json", "state.json.new", "alive"]),
                       (ACTIONS, [code + ".json", code + ".json.new"]),
                       (ACT_DIR, [code + ".done", code + ".undo.json", code + ".undo.json.new", "done.log", "done.log.new", "changed",
                                  "changed.new", "lock"])):
        for name in names:
            path = lab.path(rel + "/" + name)
            if not os.path.lexists(path):
                with open(path, "wb") as fh:
                    fh.write(b"{}")
            made.append(rel + "/" + name)
    for rel in (LOGINS_JSON, LOGINS_JSON + ".new"):
        if not os.path.lexists(lab.path(rel)):
            with open(lab.path(rel), "wb") as fh:
                fh.write(b"{}")
        made.append(rel)
    return made


def btn_installed(ctx, attr, name, **more):
    """The lab an earlier group left with the buttons installed and on, or a new one (when this group is run alone)."""
    lab = getattr(ctx, attr, None)
    if lab is None or not os.path.exists(lab.path(BTN_UNIT_FILE)):
        lab = Lab(ctx, name)
        r = lab.play(btn(ctx, detection_test_alert=False, **more))
        if not eq(WHO, "(lab) an install with the buttons for %s" % name, r.rc, 0):
            info(WHO, "log: " + r.n[-1500:])
            return None
        lab.calls()
        lab.marks()
    return lab


# --------------------------------------------------------------------- a17
@group
def a17_buttons_values(ctx):
    """The buttons: R08-11 to R08-15 and the shape of every new value, refused before anything is read"""
    lab = Lab(ctx, "btn-values")
    before = snap(lab.root)
    base = btn(ctx)

    def refused(what, extra, texts):
        v = dict(base)
        v.update(extra)
        r = lab.play(v)
        texts = [texts] if isinstance(texts, str) else texts
        check(WHO, "a17 " + what, r.rc != 0 and all(r.has(t) for t in texts) and r.has(NOTHING) and r.out is None,
              "rc %s: %s" % (r.rc, r.n[-700:]))
        return r

    refused("R08-11: detection_buttons: true with detection_enabled: false", {"detection_enabled": False},
            ["[R08-11] detection_buttons is true for localhost, but detection_enabled is false",
             "Set detection_enabled: true, or set detection_buttons: false"])
    refused("R08-11: also together with -e detection_remove=true, and it says what to set", {"detection_enabled": False, "detection_remove": True},
            ["[R08-11]", "To take everything out with -e detection_remove=true, set detection_buttons: false as well"])
    refused("R08-12: detection_buttons_remove together with detection_buttons: true", {"detection_buttons_remove": True},
            ["[R08-12] detection_buttons_remove and detection_buttons are both true for localhost",
             "set detection_buttons: false in host_vars and run once with -e detection_buttons_remove=true"])
    refused("R08-12: detection_buttons_remove with detection_enabled: false (it must leave the alerts working)",
            {"detection_enabled": False, "detection_buttons": False, "detection_buttons_remove": True},
            ["[R08-12] detection_buttons_remove is set for localhost, but detection_enabled is false",
             "To take everything out, login alerts too, use -e detection_remove=true instead"])
    refused("detection_buttons: maybe", {"detection_buttons": "maybe"}, ["detection_buttons (maybe)", "must each be true or false"])
    refused("detection_buttons_block and detection_buttons_remove that are not true or false",
            {"detection_buttons_block": "perhaps", "detection_buttons_remove": "later"},
            ["detection_buttons_block (perhaps)", "detection_buttons_remove (later)", "must each be true or false"])
    refused("each of the three lists given as one string: all three are said in one message, each with its ID",
            {"detection_buttons_users": "111111111", "detection_buttons_never_lock": OTHER_FP, "detection_buttons_never_stop": "postgresql.service"},
            ["[R08-13] detection_buttons_users must be a list of Telegram account numbers",
             "[R08-14] detection_buttons_never_lock must be a list of fingerprints",
             "[R08-15] detection_buttons_never_stop must be a list of unit names"])
    # Values that auto-sec-detect and auto-sec-act would drop without a word. The first item of each list is a good one.
    users = [OWNER, 0, -5, "abc", 1.5, True, "0123", 2 ** 62, "111 222", "", "12345678901234567890", {"id": OWNER}]
    keys = [OTHER_FP, "SHA256:short", "MD5:" + "a" * 43, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholderPlacehold lab",
            7, OTHER_FP + "\n", {"fingerprint": OTHER_FP}]
    units = ["ok.service", "two words.service", "a/b.service", "x" * 129, 7, "semi;colon", "new\nline"]
    r = refused("values of another shape in the three lists: every bad item is named, with its list's ID",
                {"detection_buttons_users": users, "detection_buttons_never_lock": keys, "detection_buttons_never_stop": units},
                ["[R08-13] detection_buttons_users item %d is not the number of a Telegram account (a positive whole number)" % i
                 for i in range(2, len(users) + 1)]
                + ["[R08-14] detection_buttons_never_lock item %d is not a fingerprint like SHA256:<43 characters>" % i
                   for i in range(2, len(keys) + 1)]
                + ["[R08-15] detection_buttons_never_stop item %d is not a unit name" % i for i in range(2, len(units) + 1)])
    check(WHO, "a17 ... and the good first item of each list is not named", not r.has("detection_buttons_users item 1 ")
          and not r.has("detection_buttons_never_lock item 1 ") and not r.has("detection_buttons_never_stop item 1 "), r.n[-900:])
    # The programs' own readers drop exactly these: the role refuses what they would not take.
    kept = [u for u in users if re.fullmatch(r"[1-9][0-9]{0,18}", str(u)) and detect.tg_id(int(str(u))) is not None]
    eq(WHO, "a17 ... auto-sec-detect's own reader would keep only the first of those accounts, a unit name only when the role takes it too",
       (kept, [u for u in units if isinstance(u, str) and re.fullmatch(r"[A-Za-z0-9@._:*?-]{1,128}", u)],
        [k for k in keys if isinstance(k, str) and detect.KEY_PRINT.fullmatch(k)]), ([OWNER], ["ok.service"], [OTHER_FP]))
    many = ["SHA256:" + ("%043d" % i) for i in range(65)]
    refused("more than 64 values in each list",
            {"detection_buttons_users": list(range(1, 66)), "detection_buttons_never_lock": many,
             "detection_buttons_never_stop": ["u%d.service" % i for i in range(65)]},
            ["[R08-13] detection_buttons_users holds more than 64 numbers", "[R08-14] detection_buttons_never_lock holds more than 64 keys",
             "[R08-15] detection_buttons_never_stop holds more than 64 names"])
    eq(WHO, "a17 the lab tree is unchanged after all of them, fail2ban was never asked, no message was sent",
       (diff(before, snap(lab.root)), lab.f2b_calls(), ctx.sink.new()), ([], [], []))
    r = lab.play(btn(ctx, detection_buttons_users=[1, "4611686018427387903", OWNER, OWNER],
                     detection_buttons_never_stop=["postgresql.service", "pm2-*.service", "a?c.service", "x:y@z_1.service", "u" * 128],
                     detection_buttons_never_lock=[OTHER_FP, QUIET_FP], detection_buttons_block="no"),
                 args=["-e", "autosec_plan_only=true"])
    check(WHO, "a17 the widest values that are allowed pass, and the plan shows them (who may press by number, the keys shortened)",
          r.rc == 0 and r.has('buttons: on; may press: the Telegram accounts 1, 4611686018427387903, %d; never stopped, next to the built-in '
                              'list: postgresql.service, pm2-*.service, a?c.service, x:y@z_1.service, %s; never locked, next to the quiet '
                              'keys: SHA256:kYCV...dEHFOQ, SHA256:91kT...z+JXR8; "Not me" blocks the address: no' % (OWNER, "u" * 128)),
          (r.rc, r.n[-1500:]))
    r = lab.play(dict(OFF_BK, detection_buttons_remove=True))
    check(WHO, "a17 -e detection_buttons_remove=true next to -e detection_remove=true is no refusal (everything goes anyway)",
          r.rc == 0 and not r.has("[R08-12]") and r.has("removal: nothing of auto_sec's detection is on this server"), (r.rc, r.n[-400:]))


# --------------------------------------------------------------------- a18
@group
def a18_buttons_plan(ctx):
    """The buttons: the plan of a first install, every note, the plan id, --check"""
    lab = Lab(ctx, "btn-plan")
    L = lab.root
    before = snap(L)
    v = on(ctx, detection_login_hook=False, detection_buttons=True)         # no account is named, and the chat is a group
    r = lab.play(v, args=["-e", "autosec_plan_only=true"])
    eq(WHO, "a18 plan only: the run passes", r.rc, 0)
    lines = [
        "08 detection: write: folders, root only (0700): %s/etc/auto-sec, %s/var/spool/auto-sec, %s/var/spool/auto-sec/events, "
        "%s/var/lib/auto-sec/detect, %s/%s, %s/%s, %s/%s, %s/%s" % (L, L, L, L, L, ORDERS, L, LISTEN, L, ACTIONS, L, ACT_DIR),
        "write: %s/usr/local/sbin/auto-sec-detect" % L,
        "write: %s/%s: the acting program of the buttons" % (L, ACT_BIN),
        'journal reader only; break-in alerts: off; buttons: on; may press: NOBODY yet (N08-12); never stopped, next to the built-in list: '
        'none; never locked, next to the quiet keys: none; "Not me" blocks the address: yes; TEST MODE: messages go to %s' % ctx.sink.api,
        "write: %s/%s: the acting program's unit (auto-sec-act.path starts it when a pressed button waits; this run does not start it)"
        % (L, ACT_JOB_FILE),
        "write: %s/%s" % (L, ACT_PATH_FILE),
        "write: %s/%s" % (L, BTN_UNIT_FILE),
        "start: auto-sec-alert.service: the sender (start at boot) (start)",
        "start: %s: starts the acting program when a pressed button waits (start at boot) (start)" % ACT_PATH,
        "start: %s: the listener of the buttons (start at boot) (start)" % BTN_UNIT,
        "network-call: from now on, from the server to api.telegram.org: a message at every login that is not quiet, one a day at 09:00, "
        "and one when detection stops or has a problem",
        BTN_NOW,
        "network-call: one test message now, from the server to api.telegram.org",
        "server: 15 files, 0 packages, 7 services (re)started, 0 firewall rules, 3 outside service(s) called",
        "plan only: nothing changes in this run",
    ]
    eq(WHO, "a18 every line of the plan for the buttons: 4 folders, the acting program, 3 unit files, 2 units, what the server asks "
            "Telegram from now on, the totals", [ln for ln in lines if not r.has(ln)], [])
    check(WHO, "a18 the acting program's own unit is never started by a run, and nothing starts it at boot",
          not r.has("start: " + ACT_JOB) and not r.has("enable: " + ACT_JOB) and not r.has("wants/" + ACT_JOB)
          and not r.has(ACT_JOB + " (start"), r.n[-900:])
    eq(WHO, "a18 the notes: nobody can press yet (N08-12), fail2ban's jail is not active (N08-13), only 'Not me' without break-in "
            "alerts (N08-14), one bot for one server (N08-15)", [n[:8] for n in (N12, N13, N14, N15) if not r.has(n)], [])
    check(WHO, "a18 ... and no note that belongs to another case", not r.has("[N08-16]") and not r.has("[N08-17]") and not r.has("[W08-2]"))
    eq(WHO, "a18 what the preflight planned, and the report's line about the buttons",
       (r.out["apply"], r.out["plan"]["buttons"], r.out["plan"]["buttons_on"], r.out["plan"]["btn_fresh"], r.out["plan"]["btn_listen"],
        len(r.out["plan"]["write"]), r.out["plan"]["reload"], r.out["btn_report"], r.out["btn_log"], r.out["plan"]["btn_rm"]),
       (True, True, True, True, True, 14, False, "not installed yet: this run installs them", [],
        {"files": [], "links": [], "dirs": [], "stop": [], "job": False}))
    eq(WHO, "a18 the lab tree is unchanged, nothing was started, no message was sent, and fail2ban was asked one thing",
       (diff(before, snap(L)), lab.calls(), ctx.sink.new(), lab.f2b_calls()), ([], [], [], ["status sshd"]))
    pid = r.plan_id()
    # Two accounts, break-in alerts too, and a jail that is active.
    v2 = dict(v, detection_buttons_users=[OWNER, 222222222], detection_breakin=True)
    r2 = lab.play(v2, args=["-e", "autosec_plan_only=true"], env={"LAB_F2B": "on"})
    check(WHO, "a18 two accounts named, break-in alerts on, the jail sshd active: only the note about the one bot is left (N08-15), "
               "and the plan names the accounts",
          r2.rc == 0 and r2.has(N15) and not r2.has("[N08-12]") and not r2.has("[N08-13]") and not r2.has("[N08-14]")
          and r2.has("break-in alerts: on; buttons: on; may press: the Telegram accounts %d, 222222222; never stopped" % OWNER)
          and r2.has(BTN_NOW) and r2.plan_id() not in ("", pid), (r2.rc, r2.plan_id(), r2.n[-1500:]))
    check(WHO, "a18 ... of fail2ban's answer only yes or no came back: the address it names as blocked is in no output",
          lab.f2b_calls() == ["status sshd"] and BANNED not in r2.log and BANNED not in json.dumps(r2.out))
    # The plan as an operator gets it (no test switch). Its id does not hold
    # the sink's port, so run.sh can compare it between ansible-core versions.
    plain = {k: val for k, val in v2.items() if k not in ("autosec_ci", "autosec_ci_detect_api")}
    rp = lab.play(plain, args=["-e", "autosec_plan_only=true"], ci=False, env={"LAB_F2B": "on"})
    check(WHO, "a18 the plan as an operator gets it (no test switch): the same lines without TEST MODE",
          rp.rc == 0 and not rp.has("TEST MODE") and bool(rp.plan_id()) and rp.plan_id() != r2.plan_id() and rp.has(BTN_NOW)
          and rp.has('"Not me" blocks the address: yes"') and diff(before, snap(L)) == [], (rp.rc, rp.n[-900:]))
    info(WHO, "plan id a18 = %s" % rp.plan_id())
    r3 = lab.play(dict(v2, detection_buttons_users=[OWNER, 333333333]), args=["-e", "autosec_plan_only=true"], env={"LAB_F2B": "on"})
    check(WHO, "a18 another account in the list gives another plan id: your OK for a plan is an OK for exactly these accounts",
          r3.rc == 0 and r3.plan_id() not in ("", pid, r2.plan_id()) and r3.has("the Telegram accounts %d, 333333333;" % OWNER),
          (r3.rc, r2.plan_id(), r3.plan_id()))
    lab.f2b_calls()
    r4 = lab.play(dict(v2, detection_buttons=False), args=["-e", "autosec_plan_only=true"], env={"LAB_F2B": "on"})
    check(WHO, "a18 the same server without the buttons: another id, 'buttons: off', no file, unit, folder or call of theirs, "
               "no note, and fail2ban is not asked",
          r4.rc == 0 and r4.plan_id() not in ("", r2.plan_id()) and r4.has("break-in alerts: on; buttons: off; TEST MODE")
          and not r4.has("auto-sec-act") and not r4.has(BTN_UNIT) and not r4.has(L + "/" + ORDERS) and not r4.has("the listener asks")
          and not any(r4.has("[N08-%d]" % i) for i in (12, 13, 14, 15, 16, 17)) and lab.f2b_calls() == []
          and r4.out["btn_report"] == "off (detection_buttons: false): no buttons under auto_sec's alerts on this server"
          and r4.out["plan"]["buttons"] is False, (r4.rc, r4.plan_id(), r4.out and r4.out["btn_report"], r4.n[-900:]))
    r5 = lab.play(dict(v, telegram_chat_id="123456789", detection_buttons_block=False), args=["-e", "autosec_plan_only=true"])
    check(WHO, "a18 a private chat and no account named: the chat itself may press (no N08-12); with detection_buttons_block: false "
               "fail2ban is not asked and N08-13 is not said",
          r5.rc == 0 and r5.has('buttons: on; may press: the chat itself (a private chat with the bot); never stopped, next to the built-in '
                                'list: none; never locked, next to the quiet keys: none; "Not me" blocks the address: no')
          and not r5.has("[N08-12]") and not r5.has("[N08-13]") and r5.has(N14) and r5.has(N15) and lab.f2b_calls() == [],
          (r5.rc, r5.n[-1200:]))
    r6 = lab.play(v, args=["--check"])
    check(WHO, "a18 --check: passes, says what the real run does, changes nothing; the same plan has the same id again",
          r6.rc == 0 and r6.has("Check mode: the real run writes") and r6.has("%s/%s" % (L, ACT_BIN)) and r6.has(BTN_UNIT)
          and diff(before, snap(L)) == [] and lab.calls() == [] and ctx.sink.new() == [] and bool(pid) and r6.plan_id() == pid,
          (r6.rc, pid, r6.plan_id(), diff(before, snap(L)), r6.n[-500:]))


# --------------------------------------------------------------------- a19
@group
def a19_buttons_install(ctx):
    """The buttons: the install into the lab, the real listener and a press, a second run, changes, M08-8, false after true"""
    lab = Lab(ctx, "btn")
    L = lab.root
    f2b = {"LAB_F2B": "on"}
    v = bk(ctx, detection_buttons=True, detection_buttons_users=[OWNER],
           detection_buttons_never_stop=["postgresql.service", "pm2-*.service"], detection_buttons_never_lock=[OTHER_FP])
    t0 = time.time()
    r = lab.play(v, env=f2b)
    if not eq(WHO, "a19 the install with break-in alerts and the buttons passes", r.rc, 0):
        info(WHO, "log: " + r.n[-2500:])
        return
    eq(WHO, "a19 the acting program (0700), its unit, the unit that starts it and the listener's unit (0644), and the four folders (0700) are there",
       {rel: (stat.S_IMODE(os.lstat(lab.path(rel)).st_mode) if os.path.exists(lab.path(rel)) else None) for rel in BTN_FILES + BTN_DIRS},
       {ACT_BIN: 0o700, ACT_JOB_FILE: 0o644, ACT_PATH_FILE: 0o644, BTN_UNIT_FILE: 0o644, ORDERS: 0o700, LISTEN: 0o700, ACTIONS: 0o700,
        ACT_DIR: 0o700})
    eq(WHO, "a19 the program and the three units are byte for byte the role's files",
       [n for n, src in ((ACT_BIN, "auto-sec-act"), (ACT_JOB_FILE, ACT_JOB), (ACT_PATH_FILE, ACT_PATH), (BTN_UNIT_FILE, BTN_UNIT))
        if sha(lab.path(n)) != sha(os.path.join(pam.FILES, src))], [])
    eq(WHO, "a19 two links start the listener and the unit that starts the acting program at boot (no systemctl enable); the acting "
            "program's own unit has no link",
       ([os.readlink(lab.path(ln)) if os.path.islink(lab.path(ln)) else None for ln in (BTN_LINK, ACT_LINK)],
        [rel for rel in snap(L) if rel.endswith(".wants/" + ACT_JOB)]), ([lab.path(BTN_UNIT_FILE), lab.path(ACT_PATH_FILE)], []))
    eq(WHO, "a19 systemd was asked to start the five units, the watcher, the unit that starts the acting program and then the listener: "
            "never the acting program itself, and no daemon-reload for new unit files",
       lab.calls(), ["start " + u for u in UNITS + [BK_UNIT, ACT_PATH, BTN_UNIT]])
    started = lab.marks()
    check(WHO, "a19 ... each of them while the mark of a running auto_sec run was fresh (no 'the watcher was stopped' during a run)",
          [(verb, u) for verb, u, _age in started] == [("start", u) for u in UNITS + [BK_UNIT, ACT_PATH, BTN_UNIT]]
          and all(age is not None and age < 300 for _v, _u, age in started), started)
    # The names in the role's tables against the programs' own, and against the one unit that is shut into two folders.
    rw = [ln.split("=", 1)[1].split() for ln in read(os.path.join(pam.FILES, BTN_UNIT)).split("\n") if ln.startswith("ReadWritePaths=")]
    eq(WHO, "a19 the four folders the role made are the ones the three programs use, and the two that the listener's unit may write into "
            "are among them",
       (rw, detect.ORDERS, detect.STATE + "/" + detect.LISTEN, detect.STATE + "/" + detect.ACTIONS, detect.STATE + "/" + detect.LOGINS_FILE,
        detect.ACT, act.ORDERS, act.RECORDS, act.LOGINS, act.OWN),
       ([["/" + ORDERS, "/" + LISTEN]], "/" + ORDERS, "/" + LISTEN, "/" + ACTIONS, "/" + LOGINS_JSON, "/" + ACT_DIR, "/" + ORDERS,
        "/" + ACTIONS, "/" + LOGINS_JSON, "/" + ACT_DIR))
    conf = lab.conf("detect.conf", "detect")
    eq(WHO, "a19 the settings hold the five values of the buttons",
       {k: conf.get(k) for k in ("buttons", "button_users", "never_stop", "never_lock", "block", "breakin")},
       {"buttons": "true", "button_users": str(OWNER), "never_stop": "postgresql.service pm2-*.service", "never_lock": OTHER_FP,
        "block": "true", "breakin": "true"})
    detect.ROOT = act.ROOT = L
    try:
        got, got_act = detect.load_conf(), act.load_conf()
    finally:
        detect.ROOT = act.ROOT = ""
    eq(WHO, "a19 the real auto-sec-detect reads them without a complaint: the buttons are on, the one account may press, and the two "
            "services of yours never get a 'Stop' button",
       (got["buttons"], sorted(detect.may_press(got)), got["never_stop"], sorted(got["never_lock"]), got["bad"],
        detect.never_stop("pm2-root.service", got["never_stop"]), detect.never_stop("nginx.service", got["never_stop"])),
       (True, [OWNER], ["postgresql.service", "pm2-*.service"], [OTHER_FP], [], True, False))
    eq(WHO, "a19 the real auto-sec-act reads the same: on, the address block on, the same services, and the quiet key next to yours",
       (got_act["buttons"], got_act["block"], got_act["never_stop"], sorted(got_act["never_lock"])),
       (True, True, ["postgresql.service", "pm2-*.service"], sorted([OTHER_FP, QUIET_FP])))
    pid = lab.listener_pid()
    last = heard(lab, t0)
    polls = sink_lines(ctx, "polls")
    check(WHO, "a19 the REAL listener was started by the run, keeps its state in the folder the role made, and asks (the fake) Telegram "
               "for presses of buttons and nothing else, with one question that may stay open for %d seconds" % detect.POLL,
          pid > 0 and last > 0 and os.path.exists(lab.path(LISTEN + "/alive")) and bool(polls)
          and polls[-1].get("timeout") == detect.POLL and polls[-1].get("allowed_updates") == ["callback_query"], (pid, last, polls[-1:]))
    st = lab.status()
    eq(WHO, "a19 the installed sender watches all of it: login alerts on, the watcher on, the buttons on, one account may press, no problem",
       (st.get("verdict"), st.get("breakin_verdict"), st.get("buttons_verdict"), st.get("buttons_may_press"), st.get("problems")),
       ("on", "on", "on", 1, []))
    check(WHO, "a19 the status after the run, for the report: the program's own line, with a count and no number of an account",
          r.after["status"]["buttons"] == "on" and int(r.after["status"]["may_press"]) == 1     # (2.16 keeps a number in a fact as text)
          and r.after["btn_report"].startswith("on, 1 account(s) may press, last answer from Telegram ")
          and str(OWNER) not in json.dumps(r.after), r.after)
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a19 one test message went out, and nothing else; fail2ban was asked one thing, and its jail is active (no N08-13)",
          len(msgs) == 1 and msgs[0].startswith("auto_sec test ") and lab.f2b_calls() == ["status sshd"] and not r.has("[N08-13]")
          and not r.has("[N08-14]") and r.has(N15) and BANNED not in r.log, (msgs, r.n[-600:]))
    timer(ctx, lab, "a19")

    # a login, its alert with a button, and two presses
    rec = dict(fixture(kind="accepted", method="password", user="root"))
    rec["__REALTIME_TIMESTAMP"] = str(int(time.time() * 1000000))
    seen = len(ctx.sink.all())
    lab.event(rec)
    end = time.monotonic() + 20
    alert = None
    while alert is None and time.monotonic() < end:
        alert = ([m for m in ctx.sink.all()[seen:] if "logged in over SSH" in m.get("text", "")] or [None])[0]
        time.sleep(0.3)
    ctx.sink.new()
    rows = (alert or {}).get("reply_markup", {}).get("inline_keyboard", [])
    data = rows[0][0].get("callback_data", "") if rows and rows[0] else ""
    code = data[2:]
    check(WHO, "a19 a login alert of the real sender now has the button 'Not me', and the sender wrote down what it would do, and the "
               "login, in the places the role made",
          bool(alert) and len(rows) == 1 and rows[0][0].get("text") == "Not me" and bool(re.fullmatch(r"a:[0-9a-f]{32}", data))
          and os.path.isfile(lab.path(ACTIONS + "/" + code + ".json")) and os.path.isfile(lab.path(LOGINS_JSON))
          and stat.S_IMODE(os.lstat(lab.path(ACTIONS + "/" + code + ".json")).st_mode) == 0o600, (alert, btn_things(lab)))
    if alert and code:
        mid = alert["n"]
        press(ctx, 1, STRANGER, mid, "a:" + code)
        told = answered(ctx, "q1")
        check(WHO, "a19 a press from an account that is not named: it is told so, with its own number (that is how you learn yours), "
                   "and no order is written",
              told == "This Telegram account may not press auto_sec's buttons on localhost. Its number is %d." % STRANGER
              and os.listdir(lab.path(ORDERS)) == [], (told, os.listdir(lab.path(ORDERS))))
        press(ctx, 2, OWNER, mid, "a:" + code)
        first = answered(ctx, "q2")
        press(ctx, 3, OWNER, mid, "y:" + code)
        second = answered(ctx, "q3")
        orders = os.listdir(lab.path(ORDERS))
        check(WHO, "a19 the named account presses and says Yes: the listener writes one order (0600) into the folder the role made",
              first == "Press Yes within a minute to do it." and second == "Working on it. The result comes as a message."
              and len(orders) == 1 and bool(re.fullmatch(r"o\.[0-9A-Za-z._-]+\.ord", orders[0]))
              and stat.S_IMODE(os.lstat(lab.path(ORDERS + "/" + orders[0])).st_mode) == 0o600, (first, second, orders))
        # Nothing plays auto-sec-act.path in the lab, so no acting program takes the order: it is taken away by hand.
        for name in orders:
            os.remove(lab.path(ORDERS + "/" + name))
    open(os.path.join(ctx.sink.dir, "updates"), "w").close()        # a later listener must not be handed these presses again

    # a second run
    skip = ("var/lib/auto-sec/detect", "var/spool/auto-sec/events", BK_DIR)
    installed = snap(L, skip=skip)
    lab.calls()
    r = lab.play(v, env=f2b)
    check(WHO, "a19 the second run: no change, and the plan shows the buttons' own line",
          r.rc == 0 and r.has("08 detection: no change") and r.out["plan_08"] == [] and r.out["apply"] is False
          and bool(re.search(r"08 detection: buttons: on, 1 account\(s\) may press, last answer from Telegram 20\d\d-", r.n))
          and r.has(N15) and not r.has(BTN_NOW) and r.out["btn_report"].startswith("on, 1 account(s) may press, "),
          (r.rc, r.out and r.out["btn_report"], r.n[-1200:]))
    eq(WHO, "a19 the second run wrote nothing, started nothing, sent nothing",
       (diff(installed, snap(L, skip=skip)), lab.calls(), ctx.sink.new()), ([], [], []))

    # What the acting program wrote down, for the report. And the program on the server is not trusted: an
    # auto-sec-detect that someone with root changed, and a list with braces, control characters and far too much.
    log = ["2026-12-01 10:%02d:00 UTC  0123abcd  not_me  by %d  done" % (i, OWNER) for i in range(14)]
    log[12] = "2026-12-01 10:12:00 UTC  {{ 7 * 7 }}  `id` \x1b[31m {% raw %}  by 1  x"
    log[13] = "2026-12-01 10:13:00 UTC  " + "long " * 100
    with open(lab.path(ACT_DIR + "/done.log"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(log) + "\n")
    hostile = os.path.join(lab.base, "hostile-detect")
    pam.write(hostile, "#!/bin/sh\n# (lab) stands for an auto-sec-detect that someone with root changed\ncat \"$0.$1\"\n", 0o755)
    pam.write(hostile + ".status", json.dumps({
        "verdict": "on", "line": "detection: on, last alive message never", "mode": "journal", "test_mode": False,
        "buttons_verdict": "on", "buttons_line": "on, {{ 7 * 7 }} {% raw %} \x1b[31m`id` " + "x" * 600,
        "buttons_may_press": "a great many"}) + "\n")
    r = lab.play(dict(v, _det_cmd=[hostile]), args=["-e", "autosec_plan_only=true"], env=f2b)
    got = (r.out or {}).get("btn_log", [])
    check(WHO, "a19 for the report: the last 10 lines of what the acting program wrote down, each cut to 300 characters, without "
               "braces or control characters",
          r.rc == 0 and len(got) == 10 and got[0] == log[4] and got[8] == "2026-12-01 10:12:00 UTC  ?? 7 * 7 ??  `id` ?[31m ?% raw %?  by 1  x"
          and 295 <= len(got[9]) <= 300 and got[9].startswith("2026-12-01 10:13:00 UTC  long long ")
          and all(re.fullmatch(r"[ -z|~]*", ln) for ln in got), (r.rc, got[:1], got[8:]))
    line = r.out["status"]["buttons_line"] if r.out else ""
    check(WHO, "a19 a changed auto-sec-detect: its line about the buttons is shown cut and cleaned, a count that is no number counts as 0, "
               "and nothing of it is run as a template",
          r.rc == 0 and line.startswith("on, ?? 7 * 7 ?? ?% raw %? ?[31m`id`") and len(line) <= 303 and int(r.out["status"]["may_press"]) == 0
          and r.out["btn_report"] == line and r.has("08 detection: buttons: on, ?? 7 * 7 ?? ?% raw %? ?[31m`id`")
          and "{{ 7" not in r.log and "49" not in line, (r.rc, line[:80], r.out and r.out["status"]))
    os.remove(lab.path(ACT_DIR + "/done.log"))

    # a changed setting
    lab.calls()
    old_pid = lab.listener_pid()
    v = dict(v, detection_buttons_users=[OWNER, 222222222])
    r = lab.play(v, env=f2b)
    check(WHO, "a19 one more account: the plan replaces the settings and restarts the sender, the journal reader and the listener, "
               "which reads its settings only when it starts",
          r.rc == 0 and r.has("08 detection: replace: %s/etc/auto-sec/detect.conf (0600): " % L)
          and r.has("may press: the Telegram accounts %d, 222222222;" % OWNER)
          and r.has("restart: %s: the listener of the buttons (restart)" % BTN_UNIT) and not r.has("restart: " + ACT_PATH)
          and not r.has("restart: " + BK_UNIT) and not r.has(BTN_NOW) and not r.has("daemon-reload: systemd"), (r.rc, r.n[-900:]))
    eq(WHO, "a19 ... systemd restarted those three, nothing else, and the settings name both accounts",
       (lab.calls(), lab.conf("detect.conf", "detect").get("button_users")),
       (["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "restart " + BTN_UNIT], "%d 222222222" % OWNER))
    st = lab.status()
    check(WHO, "a19 ... another listener runs now, and two accounts may press",
          lab.listener_pid() not in (0, old_pid) and st.get("buttons_verdict") == "on" and st.get("buttons_may_press") == 2
          and st.get("problems") == [], (old_pid, lab.listener_pid(), st))
    eq(WHO, "a19 ... a test message went out, and no 'the watcher was stopped' message", [t[:13] for t in ctx.sink.new(wait=5)], ["auto_sec test"])
    v = dict(v, detection_test_alert=False)

    # dead
    gone = lab.listener_pid()
    if gone:                    # (never signal 0: that would be this test's own process group)
        os.kill(gone, signal.SIGTERM)
    end = time.monotonic() + 10
    while gone and os.path.isdir("/proc/%d" % gone) and time.monotonic() < end:
        time.sleep(0.1)
    os.remove(os.path.join(lab.sd, "unit." + BTN_UNIT))
    old = time.time() - 3600
    os.utime(lab.path(LISTEN + "/alive"), (old, old))
    r = lab.play(v, args=["-e", "autosec_plan_only=true"], env=f2b)
    check(WHO, "a19 the listener is gone: the plan says 'buttons: DEAD' (W08-2) and plans to start it; login alerts and break-in "
               "alerts stay on",
          r.rc == 0 and r.has("[W08-2] WARNING: buttons: DEAD (the listener of the buttons is not running (%s: inactive)) on localhost. "
                              "No press is heard until the listener runs again. On the server: sudo auto-sec-detect status" % BTN_UNIT)
          and r.has("08 detection: start: %s: the listener of the buttons (start)" % BTN_UNIT) and r.out["status"]["buttons"] == "dead"
          and r.out["status"]["verdict"] == "on" and r.out["bk_status"]["verdict"] == "on"
          and r.out["btn_report"] == "DEAD (the listener of the buttons is not running (%s: inactive)); 2 account(s) may press" % BTN_UNIT,
          (r.rc, r.out and r.out["btn_report"], r.n[-900:]))
    run_out(lab)
    lab.detect("check")
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a19 the independent checker says so in the chat by itself", len(msgs) == 1
          and msgs[0].startswith("auto_sec detection problem: localhost") and "the listener of the buttons is not running" in msgs[0], msgs)
    r = lab.play(v, env=f2b)
    check(WHO, "a19 the next run starts it again: the buttons answer 'on'",
          r.rc == 0 and r.after["status"]["buttons"] == "on" and lab.calls() == ["start " + BTN_UNIT] and lab.listener_pid() > 0,
          (r.rc, r.after, r.n[-600:]))
    run_out(lab)
    lab.detect("check")
    ctx.sink.new(wait=5)

    # false removes nothing, and switches the buttons off
    off = dict(v, detection_buttons=False)
    things = btn_things(lab)
    lab.f2b_calls()
    r = lab.play(off, env=f2b)
    check(WHO, "a19 detection_buttons: false with the buttons installed: the settings are written again with 'buttons: off', the "
               "three services are started again, and nothing is removed or stopped (N08-17)",
          r.rc == 0 and r.has("08 detection: replace: %s/etc/auto-sec/detect.conf (0600): " % L)
          and r.has("journal reader only; break-in alerts: on; buttons: off; TEST MODE") and r.has(N17)
          and not r.has("[N08-15]") and not r.has("[N08-16]") and not r.has("remove: ") and not r.has("stop: ")
          and r.out["buttons_inst"] is True and r.out["buttons_on"] is False and r.out["buttons_there"] is True
          and r.out["plan"]["btn_rm"]["files"] == [] and lab.f2b_calls() == [], (r.rc, r.out and r.out["plan"], r.n[-1200:]))
    conf = lab.conf("detect.conf", "detect")
    eq(WHO, "a19 ... systemd restarted the sender, the journal reader and the listener; every file, link and folder of the buttons "
            "is still there; the settings say buttons = false and hold none of the four other values",
       (lab.calls(), btn_things(lab) == things, conf.get("buttons"), [k for k in ("button_users", "never_stop", "never_lock", "block") if k in conf]),
       (["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "restart " + BTN_UNIT], True, "false", []))
    asked = len(sink_lines(ctx, "polls"))
    time.sleep(3)
    said = read(os.path.join(lab.sd, "listener.log"))
    check(WHO, "a19 ... the listener runs and asks Telegram nothing: its own log says so, and no question reaches the fake Telegram",
          lab.listener_pid() > 0 and "buttons are off (buttons = false in /etc/auto-sec/detect.conf): Telegram is not asked" in said
          and len(sink_lines(ctx, "polls")) == asked and TOKEN not in said, (lab.listener_pid(), asked, said[-300:]))
    st = lab.status()
    eq(WHO, "a19 ... the sender says the buttons are off, and has no problem with that; the report's line says it plainly",
       (st.get("verdict"), st.get("buttons_verdict"), st.get("problems"), r.after["btn_report"]), ("on", "off", [], BTN_OFF))
    seen = len(ctx.sink.all())
    lab.event(fixture(kind="accepted", method="password", user="root"))
    msgs = ctx.sink.new(wait=15)
    check(WHO, "a19 ... a login still sends its alert, now without a button",
          len(msgs) == 1 and "root logged in over SSH with a PASSWORD" in msgs[0] and "reply_markup" not in ctx.sink.all()[seen], msgs)
    kept = snap(L, skip=skip)
    r = lab.play(off, env=f2b)
    check(WHO, "a19 the next run with false: no change, the note again, and nothing written, started or sent",
          r.rc == 0 and r.has("08 detection: no change") and r.has(N17) and r.out["btn_report"] == BTN_OFF
          and diff(kept, snap(L, skip=skip)) == [] and lab.calls() == [] and ctx.sink.new() == [], (r.rc, r.out and r.out["btn_report"], r.n[-900:]))
    r = lab.play({"detection_enabled": False})
    check(WHO, "a19 detection_enabled: false as well: nothing is removed either, and the note names the buttons too (N08-1)",
          r.rc == 0 and r.has("08 detection: no change") and r.has("The buttons of an earlier run stay as they are too, and go with them.")
          and not r.has("[N08-17]") and diff(kept, snap(L, skip=skip)) == [] and lab.calls() == [], (r.rc, r.n[-700:]))

    # true again
    r = lab.play(v, args=["-e", "autosec_plan_only=true"], env=f2b)
    check(WHO, "a19 detection_buttons: true again: the plan writes the settings, restarts the three services, and says that the "
               "server asks Telegram for presses from now on",
          r.rc == 0 and r.has("break-in alerts: on; buttons: on; may press: the Telegram accounts %d, 222222222;" % OWNER) and r.has(BTN_NOW)
          and r.has("restart: %s: the listener of the buttons (restart)" % BTN_UNIT) and not r.has("write: %s/%s" % (L, ACT_BIN))
          and r.out["btn_report"] == "installed, but switched off in the settings on the server: this run switches them on"
          and r.out["plan"]["btn_fresh"] is False and r.out["plan"]["btn_listen"] is True, (r.rc, r.out and r.out["btn_report"], r.n[-900:]))
    t1 = time.time()
    r = lab.play(v, env=f2b)
    check(WHO, "a19 ... and the run does it: the listener asks again, and the buttons answer 'on'",
          r.rc == 0 and heard(lab, t1) > 0 and lab.status().get("buttons_verdict") == "on" and r.after["status"]["buttons"] == "on"
          and lab.calls() == ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "restart " + BTN_UNIT],
          (r.rc, r.after, r.n[-600:]))
    ctx.sink.new(wait=2)
    timer(ctx, lab, "a19, at its end")
    lab.kept = True             # a20 takes the buttons out of this lab
    ctx.btn_lab = lab

    # M08-8: a listener that does not come up
    low = Lab(ctx, "btn-down")
    jv = btn(ctx, detection_test_alert=False)
    r = low.play(jv, env={"LAB_LISTENER_DOWN": "1"})
    check(WHO, "a19 M08-8: the buttons are installed but their listener does not answer as running: the run stops and says where to look",
          r.rc != 0 and r.has("[M08-8] The buttons are installed on localhost, but their listener does not answer as running: "
                              "DEAD (the listener of the buttons is not running (%s: failed))." % BTN_UNIT)
          and r.has("The alerts work, but a press is not heard. On the server: sudo auto-sec-detect status; journalctl -u auto-sec-buttons -n 30")
          and r.has("To take the buttons out instead: detection_buttons: false and one run with -e detection_buttons_remove=true"),
          (r.rc, r.n[-900:]))
    st = low.status()
    eq(WHO, "a19 ... login alerts were installed and proven before that: on, and their status names the listener as the problem",
       (st.get("verdict"), st.get("buttons_verdict"), low.calls()), ("on", "dead", ["start " + u for u in UNITS + [ACT_PATH, BTN_UNIT]]))
    check(WHO, "a19 ... and the plan said that only 'Not me' will appear (N08-14) and that the jail sshd is not active (N08-13)",
          r.has(N13) and r.has(N14) and r.has(N15) and low.f2b_calls() == ["status sshd"], r.n[-900:])
    r = low.play(jv)
    check(WHO, "a19 the next run starts the listener: on, and nothing else is written",
          r.rc == 0 and low.calls() == ["start " + BTN_UNIT] and r.after["status"]["buttons"] == "on" and low.listener_pid() > 0
          and not r.has("write: %s" % low.path(ACT_BIN)) and low.status().get("problems") == [], (r.rc, low.status(), r.n[-700:]))
    eq(WHO, "a19 no message went out in these runs (detection_test_alert: false, and no stop message during a run)", ctx.sink.new(wait=2), [])
    timer(ctx, low, "a19, the second lab")
    low.kept = True             # a20 takes the buttons out of this lab too
    ctx.btn_down = low


# --------------------------------------------------------------------- a20
@group
def a20_buttons_removal(ctx):
    """The buttons taken out alone (-e detection_buttons_remove=true), left alone by the removal of the break-in alerts, and
    taken out with everything (-e detection_remove=true)"""
    lab = btn_installed(ctx, "btn_lab", "btn-rm", detection_breakin=True)
    if lab is None:
        return
    L = lab.root
    timer(ctx, lab, "a20")
    v = bk(ctx, detection_buttons=False, detection_test_alert=False)       # break-in alerts stay as they are
    rm = dict(v, detection_buttons_remove=True)
    skip = ("var/lib/auto-sec/detect/state.json", LISTEN + "/state.json")

    # refusals first: nothing may change
    before = snap(L, skip=skip)
    open(os.path.join(lab.sd, "pending"), "w").close()
    r = lab.play(rm)
    os.remove(os.path.join(lab.sd, "pending"))
    check(WHO, "a20 R08-5: taking the units of the buttons out ends with a daemon-reload, which would load unit edits of yours: refused",
          r.rc != 0 and r.has("[R08-5] localhost has unit edits systemd has not loaded yet: lab-edited.service. Taking the units of the "
                              "buttons out ends with a daemon-reload, which would load them too.") and r.has(NOTHING), (r.rc, r.n[-600:]))
    text = read(lab.path(ACT_BIN))
    pam.write(lab.path(ACT_BIN), "\n".join(ln for i, ln in enumerate(text.split("\n")) if i != 1), 0o700)
    r = lab.play(rm)
    check(WHO, "a20 R08-3: the acting program lost auto_sec's header line: nothing of the buttons is removed",
          r.rc != 0 and r.has("[R08-3] %s on localhost is not auto_sec's" % lab.path(ACT_BIN)) and r.has(NOTHING), (r.rc, r.n[-600:]))
    pam.write(lab.path(ACT_BIN), text, 0o700)
    eq(WHO, "a20 ... after both refusals nothing changed, nothing was stopped, no message was sent",
       (diff(before, snap(L, skip=skip)), lab.calls(), ctx.sink.new()), ([], [], []))

    # the plan
    r = lab.play(rm, args=["-e", "autosec_plan_only=true"])
    dirs = ", ".join("%s/%s" % (L, d) for d in BTN_DIRS)
    lines = [
        "08 detection: replace: %s/etc/auto-sec/detect.conf (0600): " % L,
        "journal reader only; break-in alerts: on; buttons: off; TEST MODE",
        "restart: auto-sec-alert.service: the sender (restart)",
        "restart: auto-sec-login-watch.service: the journal reader (restart)",
        "stop: " + BTN_UNIT,
        "stop: " + ACT_PATH,
        "stop: %s (the acting program: an order it is working on is finished first)" % ACT_JOB,
        "remove: %s/%s (a link)" % (L, ACT_LINK),
        "remove: %s/%s (a link)" % (L, BTN_LINK),
        "remove: %s/%s" % (L, BTN_UNIT_FILE),
        "remove: %s/%s" % (L, ACT_PATH_FILE),
        "remove: %s/%s" % (L, ACT_JOB_FILE),
        "remove: %s/%s" % (L, ACT_BIN),
        "remove: the buttons' own files in %s, and the sender's list of the last logins (%s/%s), then the folders that are empty: %s"
        % (dirs, L, LOGINS_JSON, dirs),
        "daemon-reload: systemd (the units of the buttons are gone)",
        "server: 1 files, 0 packages, 3 services (re)started, 0 firewall rules, 7 removed, 3 unit(s) stopped",
        "08 removal: a file that is not auto_sec's stays, and so does its folder",
    ]
    eq(WHO, "a20 the plan of the removal: the settings rewritten, the two restarts, the three units stopped, every link, file and "
            "folder that goes, the daemon-reload",
       ([ln for ln in lines if not r.has(ln)], r.rc), ([], 0))
    check(WHO, "a20 ... it says that what a button did stays (N08-16); nothing of PAM, no undo, nothing of the break-in alerts, no "
               "'last message' (the programs have none for the buttons); and the report line says what the run will do",
          r.has(N16) and not r.has("pam-auth-update") and not r.has("the automatic undo") and not r.has("[N08-17]")
          and not r.has("one last message") and not r.has(BK_UNIT) and not r.has(lab.path(BK_DIR))
          and r.out["btn_report"] == "being taken out by this run (-e detection_buttons_remove=true)"
          and r.out["plan"]["btn_rm"] == {"files": ["listener", "act_path", "act_service", "act"], "links": [ACT_PATH, BTN_UNIT],
                                          "dirs": [lab.path(d) for d in BTN_DIRS], "stop": [BTN_UNIT, ACT_PATH], "job": True},
          (r.out and r.out["plan"], r.n[-900:]))
    eq(WHO, "a20 ... and the plan changed nothing", (diff(before, snap(L, skip=skip)), lab.calls(), ctx.sink.new()), ([], [], []))
    pid = r.plan_id()
    r = lab.play(rm, args=["--check"])
    check(WHO, "a20 --check: says what the real run takes out, and takes nothing out; the same plan has the same id",
          r.rc == 0 and r.has("takes the buttons out (stops %s, %s, %s, removes %s/%s" % (BTN_UNIT, ACT_PATH, ACT_JOB, L, BTN_UNIT_FILE))
          and diff(before, snap(L, skip=skip)) == [] and lab.calls() == [] and ctx.sink.new() == []
          and bool(pid) and r.plan_id() == pid, (r.rc, pid, r.plan_id(), r.n[-700:]))
    r = lab.play(dict(rm, autosec_require_approval=True))
    check(WHO, "a20 with autosec_require_approval the removal needs your OK like any change (R00-4), and nothing is taken out without it",
          r.rc != 0 and r.has("[R00-4]") and r.plan_id() == pid and diff(before, snap(L, skip=skip)) == []
          and lab.calls() == [] and ctx.sink.new() == [], (r.rc, r.plan_id(), r.n[-500:]))

    # a file of yours in the acting program's folder stays, and the run says so
    made = button_files(lab)
    pam.write(lab.path(ACT_DIR + "/notes-of-mine.txt"), "mine\n")
    lab.marks()
    r = lab.play(dict(rm, autosec_require_approval=True), args=["-e", "autosec_approve=" + pid])
    left = [ACT_DIR, ACT_DIR + "/notes-of-mine.txt"]
    check(WHO, "a20 a file of yours in the acting program's folder: it stays, its folder stays, and the run stops and names the folder",
          r.rc != 0 and r.plan_id() == pid and r.has("After the removal of the buttons, these are still on localhost: %s/%s" % (L, ACT_DIR))
          and r.has("left %s/%s" % (L, ACT_DIR)) and r.has("Login alerts and break-in alerts are not touched by this")
          and btn_things(lab) == left, (r.rc, btn_things(lab), r.n[-900:]))
    check(WHO, "a20 ... every file the three programs keep in the four folders went (%d names), and the sender's list of the last "
               "logins: the removal list of the role knows them all" % len(made), len(made) == 17 and btn_things(lab) == left,
          (made, btn_things(lab)))
    check(WHO, "a20 ... an order waited in the folder, and in the lab no acting program takes one: the run waited half a minute "
               "for it, said so, and went on",
          r.has("WARNING: an order waited and the acting program did not take it on localhost. A button that was pressed in the last "
                "minutes may not have been acted on: look for its result message in your chat. The run goes on."), r.n[-1500:])
    eq(WHO, "a20 ... the listener was stopped first, after the sender had its new settings; then the unit that starts the acting "
            "program and the acting program's own unit; then systemd was told",
       lab.calls(), ["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "stop " + BTN_UNIT,
                     "stop %s %s" % (ACT_PATH, ACT_JOB), "daemon-reload", "reset-failed %s %s %s" % (BTN_UNIT, ACT_PATH, ACT_JOB)])
    stopped = lab.marks()
    check(WHO, "a20 ... all of it while the mark of a running auto_sec run was fresh: the stopped listener sends no 'the watcher was "
               "stopped', and it is really gone",
          [(verb, u) for verb, u, _age in stopped] == [("restart", "auto-sec-alert.service"), ("restart", "auto-sec-login-watch.service"),
                                                       ("stop", BTN_UNIT), ("stop", ACT_PATH), ("stop", ACT_JOB)]
          and all(age is not None and age < 300 for _v, _u, age in stopped) and lab.listener_pid() == 0, (stopped, lab.listener_pid()))
    os.remove(lab.path(ACT_DIR + "/notes-of-mine.txt"))
    ctx.sink.new(wait=2)
    r = lab.play(rm)
    check(WHO, "a20 the next removal run takes the empty folder out and has nothing else to do",
          r.rc == 0 and r.has("remove: the buttons' own files in %s/%s, and the sender's list of the last logins (%s/%s), then the folders "
                              "that are empty: %s/%s" % (L, ACT_DIR, L, LOGINS_JSON, L, ACT_DIR))
          and not r.has("stop: ") and not r.has("daemon-reload: systemd") and btn_things(lab) == [] and lab.calls() == []
          and r.has("The buttons are out of localhost. Login alerts and break-in alerts stay and keep working"),
          (r.rc, btn_things(lab), r.n[-900:]))
    st = lab.status()
    eq(WHO, "a20 login alerts and break-in alerts stay and work: on, no problem, and the settings say buttons = false and breakin = true",
       (st.get("verdict"), st.get("breakin_verdict"), st.get("buttons_verdict"), st.get("problems"),
        lab.conf("detect.conf", "detect").get("buttons"), lab.conf("detect.conf", "detect").get("breakin"), r.after["btn_report"],
        r.after["status"]["verdict"], os.path.exists(lab.path(BK_UNIT_FILE)), os.path.exists(lab.path(BK_BIN))),
       ("on", "on", "off", [], "false", "true", "taken out by this run (-e detection_buttons_remove=true)", "on", True, True))
    seen = len(ctx.sink.all())
    lab.event(fixture(kind="accepted", method="password", user="root"))
    msgs = ctx.sink.new(wait=15)
    check(WHO, "a20 ... a root login with a password still sends its alert, without a button, and the sender keeps no list of logins "
               "for the buttons any more",
          len(msgs) == 1 and "root logged in over SSH with a PASSWORD" in msgs[0] and "reply_markup" not in ctx.sink.all()[seen]
          and not os.path.exists(lab.path(LOGINS_JSON)) and not os.path.exists(lab.path(ACTIONS)), (msgs, btn_things(lab)))
    r = lab.play(rm)
    check(WHO, "a20 a removal run where nothing of the buttons is left: no change, and it says so",
          r.rc == 0 and r.has("08 detection: no change") and r.has("removal: nothing of auto_sec's buttons is on this server")
          and not r.has("[N08-16]") and lab.calls() == [] and ctx.sink.new() == []
          and r.out["btn_report"] == "off (detection_buttons: false): no buttons under auto_sec's alerts on this server", (r.rc, r.n[-600:]))
    # The way most servers get the buttons: login alerts and break-in alerts are there already (the README shows this plan).
    kept = snap(L, skip=skip)
    r = lab.play(dict(v, detection_buttons=True, detection_buttons_users=[OWNER]), args=["-e", "autosec_plan_only=true"], env={"LAB_F2B": "on"})
    lines = [
        "08 detection: write: folders, root only (0700): %s" % dirs,
        "write: %s/%s: the acting program of the buttons" % (L, ACT_BIN),
        "replace: %s/etc/auto-sec/detect.conf (0600): " % L,
        'break-in alerts: on; buttons: on; may press: the Telegram account %d; never stopped, next to the built-in list: none; never '
        'locked, next to the quiet keys: none; "Not me" blocks the address: yes; TEST MODE' % OWNER,
        "write: %s/%s: the acting program's unit (auto-sec-act.path starts it when a pressed button waits; this run does not start it)"
        % (L, ACT_JOB_FILE),
        "write: %s/%s" % (L, ACT_PATH_FILE),
        "write: %s/%s" % (L, BTN_UNIT_FILE),
        "restart: auto-sec-alert.service: the sender (restart)",
        "restart: auto-sec-login-watch.service: the journal reader (restart)",
        "start: %s: starts the acting program when a pressed button waits (start at boot) (start)" % ACT_PATH,
        "start: %s: the listener of the buttons (start at boot) (start)" % BTN_UNIT,
        BTN_NOW,
        "server: 6 files, 0 packages, 4 services (re)started, 0 firewall rules, 1 outside service(s) called",
    ]
    eq(WHO, "a20 the buttons added to a server that has login alerts and break-in alerts: the four folders, the four new files, the "
            "settings replaced, the two restarts, the two new units, what the server asks Telegram from now on",
       ([ln for ln in lines if not r.has(ln)], r.rc), ([], 0))
    check(WHO, "a20 ... and no PAM line, no daemon-reload (the unit files are new), no second 'a message at every login' line, nothing "
               "of the break-in watcher, and nothing changed",
          not r.has("pam-auth-update") and not r.has("daemon-reload: systemd") and not r.has("a message at every login that is not quiet")
          and not r.has("restart: " + BK_UNIT) and not r.has("[N08-13]") and not r.has("[N08-14]") and r.has(N15)
          and r.out["plan"]["btn_fresh"] is True and r.out["plan"]["btn_listen"] is True and r.out["plan"]["fresh"] is False
          and r.out["btn_report"] == "not installed yet: this run installs them" and diff(kept, snap(L, skip=skip)) == []
          and lab.calls() == [], (r.out and r.out["plan"], r.n[-900:]))
    lab.stop()                  # this lab is done

    # both removal switches in one run, on a server that has the buttons and no break-in alerts
    lab = btn_installed(ctx, "btn_down", "btn-both")
    if lab is None:
        return
    button_files(lab, order=False)
    r = lab.play(btn(ctx, detection_buttons=False, detection_test_alert=False, detection_buttons_remove=True, detection_breakin_remove=True))
    check(WHO, "a20 both removal switches in one run, on a server with the buttons and without break-in alerts: the buttons go, and "
               "the run says that nothing of the break-in alerts is there",
          r.rc == 0 and btn_things(lab) == [] and r.has("removal: nothing of auto_sec's break-in alerts is on this server")
          and r.has("The buttons are out of localhost. Login alerts stay and keep working") and lab.listener_pid() == 0
          and not r.has("WARNING: an order waited") and lab.status().get("verdict") == "on" and lab.status().get("problems") == [],
          (r.rc, btn_things(lab), lab.status(), r.n[-900:]))
    lab.stop()                  # this lab is done

    # The removal of the break-in alerts leaves the buttons alone. Then everything at once: -e detection_remove=true.
    lab = Lab(ctx, "btn-all")
    L = lab.root
    pristine = snap(L)
    full = bk(ctx, detection_buttons=True, detection_buttons_users=[OWNER], detection_test_alert=False)
    r = lab.play(full)
    if not eq(WHO, "a20 (lab) an install with break-in alerts and the buttons", r.rc, 0):
        info(WHO, "log: " + r.n[-1500:])
        return
    watcher_files(lab, every=True)
    quiet_login(ctx, lab)
    lab.calls()
    old_pid = lab.listener_pid()
    r = lab.play(dict(full, detection_breakin=False, detection_breakin_remove=True))
    msgs = ctx.sink.new(wait=8)
    things = btn_things(lab)
    check(WHO, "a20 -e detection_breakin_remove=true takes the break-in alerts out and leaves the buttons alone: their program, units, "
               "links and folders are all there",
          r.rc == 0 and bk_things(lab) == [] and len(msgs) == 1 and msgs[0].startswith("auto_sec: break-in alerts are being taken out")
          and all(rel in things for rel in BTN_FILES + BTN_DIRS + [BTN_LINK, ACT_LINK]) and not r.has("[N08-16]"),
          (r.rc, msgs, things, r.n[-900:]))
    st = lab.status()
    eq(WHO, "a20 ... the listener was started again with the new settings and runs; the buttons are on, and from now on only 'Not me' "
            "appears (N08-14)",
       (lab.calls(), lab.listener_pid() not in (0, old_pid), st.get("buttons_verdict"), st.get("breakin_verdict"), st.get("problems"),
        r.has(N14), lab.conf("detect.conf", "detect").get("buttons"), lab.conf("detect.conf", "detect").get("breakin")),
       (["restart auto-sec-alert.service", "restart auto-sec-login-watch.service", "restart " + BTN_UNIT, "stop " + BK_UNIT,
         "daemon-reload", "reset-failed " + BK_UNIT], True, "on", "off", [], True, "true", "false"))
    made = button_files(lab, order=False)
    r = lab.play(OFF_BK, args=["-e", "autosec_plan_only=true"])
    units = UNITS + [ACT_PATH, BTN_UNIT]
    lines = (["08 detection: network-call: one last message, from the server to api.telegram.org: login alerts are being taken out"]
             + ["stop: " + u for u in units]
             + ["stop: %s (the acting program: an order it is working on is finished first)" % ACT_JOB,
                "remove: %s/%s (a link)" % (L, ACT_LINK), "remove: %s/%s (a link)" % (L, BTN_LINK)]
             + ["remove: %s/%s" % (L, f) for f in BTN_FILES]
             + ["remove: %s/usr/local/sbin/auto-sec-detect" % L,
                "remove: auto_sec's own files in %s/var/spool/auto-sec/events, %s/var/lib/auto-sec/detect, %s/%s, %s/%s, %s/%s and %s/%s, "
                "then the folders that are empty: %s/etc/auto-sec, %s/var/spool/auto-sec, %s/var/spool/auto-sec/events, "
                "%s/var/lib/auto-sec/detect, %s/%s, %s/%s, %s/%s, %s/%s"
                % (L, L, L, ORDERS, L, LISTEN, L, ACTIONS, L, ACT_DIR, L, L, L, L, L, ORDERS, L, LISTEN, L, ACTIONS, L, ACT_DIR),
                "daemon-reload: systemd (the detection units are gone)",
                "server: 0 files, 0 packages, 1 services (re)started, 0 firewall rules, 1 outside service(s) called, 22 removed, 8 unit(s) stopped"])
    eq(WHO, "a20 the removal of everything, plan only: the units, links, files and folders of the buttons are listed with the rest, "
            "and the note says that what a button did stays (N08-16)",
       ([ln for ln in lines if not r.has(ln)], r.rc, r.has(N16), r.out and r.out["btn_report"]),
       ([], 0, True, "being taken out by this run (-e detection_remove=true)"))
    pid = r.plan_id()
    lab.marks()
    lab.calls()
    # The acting program is in the middle of an order when the removal comes (the lab's systemd says so three times).
    pam.write(os.path.join(lab.sd, "act.busy"), "3\n")
    r = lab.play(dict(OFF_BK, autosec_require_approval=True), args=["-e", "autosec_approve=" + pid])
    msgs = ctx.sink.new(wait=5)
    check(WHO, "a20 the removal of everything passes with the id of that plan as your OK, with one last message (login alerts are "
               "being taken out)",
          r.rc == 0 and bool(pid) and r.plan_id() == pid and len(msgs) == 1
          and msgs[0].startswith("auto_sec: login alerts are being taken out of localhost"), (r.rc, pid, r.plan_id(), msgs, r.n[-1200:]))
    raw = [ln for ln in read(os.path.join(lab.sd, "calls")).split("\n") if ln]
    asked = [i for i, ln in enumerate(raw) if ln == "is-active " + ACT_JOB]
    ended = [i for i, ln in enumerate(raw) if ln in ("stop " + BTN_UNIT, "stop %s %s" % (ACT_PATH, ACT_JOB))]
    check(WHO, "a20 ... the acting program was in the middle of an order: the run stopped the listener, asked until the acting "
               "program was done (4 times), and only then stopped the unit that starts it and its own unit",
          len(asked) == 4 and len(ended) == 2 and ended[0] < asked[0] and asked[-1] < ended[1]
          and not os.path.exists(os.path.join(lab.sd, "act.busy")) and not r.has("WARNING: an order waited")
          and not r.has("was still at work"), (asked, ended, raw))
    eq(WHO, "a20 ... systemd: the listener is stopped first, then the unit that starts the acting program and the acting program's "
            "own unit, then the others, then daemon-reload, then every stopped unit's failed mark is forgotten",
       lab.calls(), ["stop " + BTN_UNIT, "stop %s %s" % (ACT_PATH, ACT_JOB),
                     "stop " + " ".join(reversed(UNITS)) + " auto-sec-alive.service auto-sec-check.service", "daemon-reload",
                     "reset-failed auto-sec-notify@*.service " + " ".join(reversed(units))
                     + " auto-sec-alive.service auto-sec-check.service " + ACT_JOB])
    stopped = lab.marks()
    check(WHO, "a20 ... every unit was stopped while the mark of a running auto_sec run was fresh, and the listener is gone",
          sorted(u for verb, u, _age in stopped if verb == "stop")
          == sorted(units + [ACT_JOB, "auto-sec-alive.service", "auto-sec-check.service"])
          and all(age is not None and age < 300 for _v, _u, age in stopped) and lab.listener_pid() == 0, (stopped, lab.listener_pid()))
    eq(WHO, "a20 ... the lab tree is as it was before the install, but for two empty folders others may share (%d files of the "
            "buttons' own went with it)" % len(made),
       (diff(pristine, snap(L)), r.after["btn_report"], r.after["report"], r.after["btn_log"]),
       (["etc/systemd/system/paths.target.wants", "var/lib/auto-sec"], "taken out by this run (-e detection_remove=true)",
        "taken out by this run (-e detection_remove=true)", []))

    # the secrets, once more over every run of the suite, with an install of the buttons at -vvv --diff
    lab = Lab(ctx, "btn-vvv")
    r = lab.play(btn(ctx), args=["-vvv", "--diff"])
    eq(WHO, "a20 an install with the buttons at -vvv --diff passes", r.rc, 0)
    ctx.sink.new(wait=3)
    said = read(os.path.join(lab.sd, "listener.log")) if os.path.exists(os.path.join(lab.sd, "listener.log")) else ""
    check(WHO, "a20 the Telegram token is in no output of any run of this suite (%d runs), and not in what the listener logs" % len(ctx.logs),
          all(TOKEN not in log and TOKEN.split(":")[1] not in log for log in ctx.logs) and "listener started" in said
          and TOKEN.split(":")[1] not in said, said[-300:])
    check(WHO, "a20 it is in the sender's settings file, and in no file of the buttons",
          TOKEN in read(lab.path("etc/auto-sec/detect.conf"))
          and [rel for rel, (kind, _m, _h) in snap(lab.root).items() if kind == "file" and rel != "etc/auto-sec/detect.conf"
               and TOKEN.encode() in open(lab.path(rel), "rb").read()] == [])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ansible", required=True)
    ap.add_argument("--x", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    shutil.rmtree(a.work, ignore_errors=True)
    os.makedirs(a.work)
    v = subprocess.run([a.ansible, "--version"], capture_output=True, text=True, check=False).stdout.split("\n")[0]
    info(WHO, v)
    ctx = Ctx(a)
    try:
        for fn in GROUPS:
            if a.only and not any(fn.__name__.startswith(o) for o in a.only.split(",")):
                continue
            made = len(ctx.labs)
            try:
                fn(ctx)
            except Exception:  # noqa: BLE001 - one broken group must not hide the others
                check(WHO, "%s: the checks of this group ran to the end" % fn.__name__, False, traceback.format_exc()[-900:])
            # A group's senders end with the group. The lab has no timer that runs the checker, and
            # a sender says so in the chat after its first 10 minutes ("the checker ... is not
            # running"). All labs share one fake Telegram, so the message of a sender that was left
            # running would land in the middle of a later group's checks. (A lab that a later group
            # goes on with is kept, and plays the timer itself: see timer().)
            for lab in ctx.labs[made:]:
                if not lab.kept:
                    lab.stop()
    finally:
        ctx.close()
    print("test_role: %d passed, %d failed" % (pam.COUNT["pass"], pam.COUNT["fail"]))
    return 1 if pam.COUNT["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
