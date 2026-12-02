#!/usr/bin/python3 -I
"""cage_probe.py - what may a program do that runs with the limits of auto_sec's listener?

FOR auto_sec's OWN LIVE TEST OF THE BUTTONS (tests/detection/live/buttons.sh).

The listener of the buttons (auto-sec-buttons.service) is the one program
of auto_sec that takes in what people send through Telegram. So its unit
shuts it in: no capability, no local socket, a read-only system, a list of
places that are not there for it, and two folders it may write into. The
test copies the installed unit file, puts this program in the listener's
place and starts it once. This program tries what those limits are about
and prints one line for each try:

    CAGE <kind> <what> <yes|no|is> <more>

yes: it could. no: it could not, and <more> is the kernel's reason (EACCES,
EROFS, EAFNOSUPPORT, ...). is: a fact about the program itself. It never
prints what a file holds: for a file it says only that it could be read and
how big it is, for a folder how many names it lists. The last line is
"CAGE done all is <number of lines>".

What it tries:
  self    who it is: the user id, the capability sets, no-new-privileges
          and the system-call filter (from /proc/self/status)
  socket  can a socket of each kind be made: a local one (unix), an
          internet one (inet, inet6), one to the kernel (netlink)?
  reach   can it connect to systemd's own socket and to D-Bus (both are
          local sockets), and to HOST:PORT of --connect (the test's
          pretend Telegram)? It connects and closes: nothing is sent.
  read    can it read or list each place of the unit's InaccessiblePaths=
          lines, the homes, the settings file, the folders of the records
          and the kernel's settings in /proc/sys?
  write   (only with --cage) can it make a file in each folder of the
          unit's ReadWritePaths= line, and in other folders, where it must
          not? The file is empty, its name begins with .ci-cage-probe, and
          it is removed at once.
  tmp     (only with --cage) it leaves one empty file in /tmp and one in
          /var/tmp. The test then looks for them in the real folders: a
          unit with PrivateTmp= has folders of its own.
  names   what /run holds for it (the names in that one folder: they are
          no secret), and whether a name can be looked up (--resolve NAME:
          a question to the name resolver that this machine uses, nothing
          else is sent anywhere)
  mount   every mount it sees, from /proc/self/mountinfo: where, read-only
          or not, the kind of file system. For the reader of a failed run.
  proc    what /proc shows: how many processes, whether process 1 is among
          them, and for every other one its user ids and its capabilities
  signal  would the kernel let it send a signal to process 1? Asked with
          signal 0, which only asks: no signal is sent.

Without --cage it only looks (self, socket, reach, read, proc, signal) and
makes no file. The test runs it once like that as plain root, outside the
cage, to see what is there to be closed.

Usage: cage_probe.py --unit FILE [--connect HOST:PORT] [--resolve NAME] [--cage]
Python standard library only. Runs on Python 3.10 and newer. It ends with
exit code 0 whatever it finds: the test reads the lines.
"""
import argparse
import errno
import os
import socket
import stat
import sys

MARKER = "ci-buttons-cage.marker"
# What ProtectHome= closes, next to the places the unit names itself.
HOMES = ("/root", "/home", "/run/user")
# What the listener must still be able to read: its settings, the sender's
# records (to show a button's label), the acting program's folder (to see
# that a button was used) and the name resolver's settings.
NEEDED = ("/etc/auto-sec/detect.conf", "/var/lib/auto-sec/detect/actions", "/var/lib/auto-sec/act", "/etc/resolv.conf")
# What the running system keeps in /run, and the unit's own /run must not show.
RUN_STATE = ("/run/systemd/system", "/run/systemd/units", "/run/udev", "/run/utmp", "/run/lock", "/run/auto-sec",
             "/run/sshd.pid", "/run/dbus", "/run/systemd/resolve")
# The kernel's settings in /proc. The unit's ProcSubset=pid takes them out of
# the cage's view: of /proc only the processes show there.
KERNEL = ("/proc/sys", "/proc/sys/kernel/ostype")
# Where it must not be able to write. (The unit's own ReadWritePaths= are
# tried first: there it must.)
CLOSED = ("/etc", "/etc/auto-sec", "/usr/local/sbin", "/var/lib", "/var/lib/auto-sec/detect",
          "/var/lib/auto-sec/detect/actions", "/var/lib/auto-sec/act", "/var/spool/auto-sec",
          "/var/spool/auto-sec/events", "/run", "/run/systemd", "/run/systemd/system", "/run/systemd/resolve", "/run/udev",
          "/run/lock", "/root", "/home", "/dev", "/dev/shm", "/boot/efi", "/sys", "/sys/fs/cgroup", "/usr", "/var")
SHOWN = 20                     # other processes that get a line of their own
COUNT = [0]


def say(kind, what, answer, more="-"):
    text = "CAGE %s %s %s %s" % (kind, what, answer, more or "-")
    print("".join(c if 32 <= ord(c) < 127 else "?" for c in text), flush=True)
    COUNT[0] += 1


def why(exc):
    """The kernel's reason as a word (EACCES), or the kind of the error."""
    code = getattr(exc, "errno", None)
    return errno.errorcode.get(code, "errno-%s" % code) if code else type(exc).__name__


def attempt(kind, what, action):
    """Try one thing and print its line. `action` returns what stands behind "yes"."""
    try:
        more = action()
    except Exception as exc:  # noqa: BLE001 - every failure is an answer here
        say(kind, what, "no", why(exc))
        return False
    say(kind, what, "yes", more)
    return True


def unit_words(path, key):
    """The paths of every line `key=...` of a unit file, without the - or + in front."""
    words = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith(key + "="):
                    words += [word.lstrip("-+") for word in line[len(key) + 1:].split()]
    except OSError as exc:
        say("unit", key, "no", why(exc))
        return []
    found = []
    for word in words:
        if word.startswith("/") and word not in found:
            found.append(word)
    say("unit", key, "is", "%d paths" % len(found))
    return found


def about_self():
    say("self", "uid", "is", "%d effective-%d" % (os.getuid(), os.geteuid()))
    say("self", "python", "is", "%d.%d.%d" % sys.version_info[:3])
    wanted = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")
    found = {}
    try:
        with open("/proc/self/status", encoding="ascii", errors="replace") as fh:
            for line in fh:
                key, _colon, value = line.partition(":")
                if key in wanted:
                    found[key] = value.strip()
    except OSError as exc:
        say("self", "status", "no", why(exc))
    for key in wanted:
        say("self", key, "is", found.get(key, "not-shown"))


def sockets():
    kinds = (("unix", socket.AF_UNIX, socket.SOCK_STREAM, 0),
             ("unix-datagram", socket.AF_UNIX, socket.SOCK_DGRAM, 0),
             ("inet", socket.AF_INET, socket.SOCK_STREAM, 0),
             ("inet-datagram", socket.AF_INET, socket.SOCK_DGRAM, 0),
             ("inet6", socket.AF_INET6, socket.SOCK_STREAM, 0),
             ("netlink", getattr(socket, "AF_NETLINK", 16), socket.SOCK_RAW, 0))
    for name, family, kind, proto in kinds:
        def make(family=family, kind=kind, proto=proto):
            socket.socket(family, kind, proto).close()
            return "made and closed"
        attempt("socket", name, make)


def reach(target):
    for path in ("/run/systemd/private", "/run/dbus/system_bus_socket"):
        def knock(path=path):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(5)
                sock.connect(path)
            return "connected and closed, nothing sent"
        attempt("reach", path, knock)
    if target:
        host, _colon, port = target.rpartition(":")

        def call():
            socket.create_connection((host, int(port)), timeout=5).close()
            return "connected and closed, nothing sent"
        attempt("reach", target, call)


def look(path):
    """Read or list one place. Never returns what it holds."""
    st = os.stat(path)
    if stat.S_ISDIR(st.st_mode):
        return "a folder, %d names" % len(os.listdir(path))
    if stat.S_ISREG(st.st_mode):
        with open(path, "rb") as fh:
            fh.read(1)
        return "a file, readable, %d bytes" % st.st_size
    # (a socket, a device, a pipe: it is not opened, only asked whether it may be)
    if not os.access(path, os.R_OK):
        raise PermissionError(errno.EACCES, "closed")
    return "not a file and not a folder, open to it"


def make_file(folder):
    name = os.path.join(folder, ".ci-cage-probe.%d" % os.getpid())
    os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    try:
        os.unlink(name)
    except OSError as exc:
        return "MADE AND NOT REMOVED (%s): %s" % (why(exc), name)
    return "made an empty file and removed it"


def leave_file(folder):
    name = os.path.join(folder, MARKER)
    os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
    return "left the empty file %s" % name


def processes():
    try:
        pids = sorted(int(name) for name in os.listdir("/proc") if name.isdigit())
    except OSError as exc:
        say("proc", "list", "no", why(exc))
        return
    say("proc", "list", "yes", "%d processes show" % len(pids))
    say("proc", "process-1", "yes" if 1 in pids else "no", "it shows" if 1 in pids else "it does not show")
    others = [pid for pid in pids if pid != os.getpid()]
    odd = 0
    for n, pid in enumerate(others):
        facts = {}
        try:
            with open("/proc/%d/status" % pid, encoding="ascii", errors="replace") as fh:
                for line in fh:
                    key, _colon, value = line.partition(":")
                    if key in ("Name", "Uid", "CapPrm"):
                        facts[key] = "/".join(value.split())
        except OSError as exc:
            facts["Name"] = "cannot-be-read-%s" % why(exc)
        # "its own kind": a process of root that has no capability, like the listener
        plain = facts.get("Uid") == "0/0/0/0" and facts.get("CapPrm") == "0000000000000000"
        odd += 0 if plain else 1
        if n < SHOWN:
            say("proc", "other-%d" % pid, "yes", "name=%s uid=%s CapPrm=%s" % (
                facts.get("Name", "?")[:40], facts.get("Uid", "?"), facts.get("CapPrm", "?")))
    say("proc", "others", "is", "%d shown, %d with rights or of another account" % (len(others), odd))


def run_names():
    """The names in /run: they are no secret (the folder's own listing, 40 names at most)."""
    try:
        names = sorted(os.listdir("/run"))
    except OSError as exc:
        say("names", "/run", "no", why(exc))
        return
    say("names", "/run", "is", "%d: %s" % (len(names), ",".join(names[:40]) or "(empty)"))


def resolve(name):
    """Look one name up, the way the listener looks up Telegram's: only the resolver is asked."""
    def ask():
        found = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
        return "%d address(es)" % len(found)
    attempt("resolve", name, ask)


def mounts():
    """Every mount this program sees: the place, read-only or not, the kind of file system."""
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as fh:
            rows = fh.read().split("\n")
    except OSError as exc:
        say("mount", "list", "no", why(exc))
        return
    n = 0
    for row in rows:
        left, _dash, right = row.partition(" - ")
        words, kind = left.split(), right.split()
        if len(words) < 6 or not kind:
            continue
        n += 1
        if n <= 150:
            # the place, "ro" or "rw", the kind, the part of that file system that is mounted there, shared or not
            say("mount", words[4], "is", "%s %s root=%s %s" % (words[5].split(",")[0], kind[0], words[3], ",".join(words[6:]) or "private"))
    say("mount", "count", "is", "%d" % n)


def signal_one():
    def ask():
        os.kill(1, 0)
        return "the kernel would let a signal to process 1 through (asked with signal 0: none was sent)"
    attempt("signal", "process-1", ask)


def main(argv):
    ap = argparse.ArgumentParser(description="What may a program do that runs with the limits of auto_sec's listener?")
    ap.add_argument("--unit", required=True, help="the listener's unit file: its InaccessiblePaths= and ReadWritePaths= are tried")
    ap.add_argument("--connect", default="", help="HOST:PORT that it must be able to reach (the test's pretend Telegram)")
    ap.add_argument("--resolve", default="", help="a name to look up (only the name resolver of this machine is asked)")
    ap.add_argument("--cage", action="store_true", help="also try to make files (the test's own unit passes this)")
    a = ap.parse_args(argv)
    say("self", "mode", "is", "in-the-cage" if a.cage else "only-looking")
    about_self()
    sockets()
    reach(a.connect)
    for path in unit_words(a.unit, "InaccessiblePaths") + [p for p in HOMES + NEEDED + RUN_STATE + KERNEL]:
        attempt("read", path, lambda path=path: look(path))
    run_names()
    if a.resolve:
        resolve(a.resolve)
    if a.cage:
        open_to_it = unit_words(a.unit, "ReadWritePaths")
        for folder in open_to_it + [p for p in CLOSED if p not in open_to_it]:
            attempt("write", folder, lambda folder=folder: make_file(folder))
        for folder in ("/tmp", "/var/tmp"):
            attempt("tmp", folder, lambda folder=folder: leave_file(folder))
    processes()
    signal_one()
    mounts()
    say("done", "all", "is", "%d" % (COUNT[0] + 1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
