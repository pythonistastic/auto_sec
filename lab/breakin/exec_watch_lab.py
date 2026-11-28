#!/usr/bin/python3 -I
"""exec_watch_lab.py - LAB ONLY. Can a small root program see every program
that is started on a server, and which service started it, without auditd,
without a package and without being able to block anything?

Two kernel sources, both read-only for the system:
  - the process connector (netlink): the kernel tells about every fork,
    exec and exit, with process ids. Nothing is lost to a race here: the
    parent of every new process is in the message itself.
  - fanotify with FAN_OPEN_EXEC (a notification, NOT a permission event):
    the kernel hands over the file that a process opens to run it. So the
    path of the program is known even when the process is gone a
    millisecond later. A notification cannot hold up or refuse anything:
    if this program dies, its marks go with it.

The order matters (round 1 got it wrong on about 1% of the programs): a
process opens its program BEFORE the kernel reports its exec. So the loop
first takes the process messages that are there, THEN empties the fanotify
queue, and only then works through those messages: every open that belongs
to one of them is in the queue by then.

For every exec this prints one JSON line: pid, parent, the unit (from the
cgroup: lab-webapp-root.service, session-4.scope, ...), the program's path,
where the path came from (fan = fanotify, proc = /proc/<pid>/exe, none),
what /proc/<pid>/exe said at that moment, and the command line when it
could still be read.

Usage: exec_watch_lab.py --out FILE [--ready FILE] [--seconds N] [--host-mounts]
  --host-mounts  mark the file systems of PID 1's mount table (through
                 /proc/1/root), for a watcher that runs in a mount namespace
                 of its own (a sandboxed systemd service)
Stops on SIGTERM or after N seconds, and prints its counters to stderr.
"""
import ctypes
import ctypes.util
import errno
import json
import os
import select
import signal
import socket
import struct
import sys
import time

libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)

FAN_CLOEXEC = 0x1
FAN_NONBLOCK = 0x2
FAN_MARK_ADD = 0x1
FAN_MARK_MOUNT = 0x10
FAN_MARK_FILESYSTEM = 0x100
FAN_OPEN_EXEC = 0x1000
FAN_Q_OVERFLOW = 0x4000
AT_FDCWD = -100
META = struct.Struct("=IBBHQii")          # struct fanotify_event_metadata

NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
EV_FORK = 0x00000001
EV_EXEC = 0x00000002
EV_EXIT = 0x80000000
SO_RCVBUFFORCE = 33

STOP = []
COUNT = {"fork": 0, "exec": 0, "exit": 0, "fan": 0, "fan_overflow": 0, "nl_overflow": 0,
         "path_fan": 0, "path_proc": 0, "path_none": 0, "loader_only": 0, "unit_direct": 0, "unit_cached": 0,
         "unit_parent": 0, "unit_none": 0, "argv": 0, "argv_none": 0, "max_pids": 0}


def stop(_s, _f):
    STOP.append(1)


def fan_open():
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_init.restype = ctypes.c_int
    fd = libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_LARGEFILE", 0))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "fanotify_init: " + os.strerror(ctypes.get_errno()))
    return fd


def fan_mark(fd, path, how):
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    libc.fanotify_mark.restype = ctypes.c_int
    if libc.fanotify_mark(fd, FAN_MARK_ADD | how, FAN_OPEN_EXEC, AT_FDCWD, path.encode()) == 0:
        return ""
    return errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))


def mounts(table):
    """(device, mount point, file system type) of every mount in a mountinfo file."""
    out = []
    with open(table, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            f = line.split()
            if " - " not in line or len(f) < 7:
                continue
            i = f.index("-")
            out.append((f[2], f[4].replace("\\040", " "), f[i + 1]))
    return out


def mark_all(fd, host):
    """One mark per file system that can hold a program. Returns what happened, per type."""
    skip = {"proc", "sysfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "pstore", "bpf",
            "configfs", "fusectl", "mqueue", "hugetlbfs", "autofs", "binfmt_misc", "efivarfs", "rpc_pipefs", "nsfs",
            "devtmpfs", "selinuxfs", "fuse.lxcfs", "fuse.snapfuse"}
    table, prefix = ("/proc/1/mountinfo", "/proc/1/root") if host else ("/proc/self/mountinfo", "")
    seen, report = set(), {}
    for dev, mp, typ in mounts(table):
        if typ in skip or dev in seen:
            continue
        seen.add(dev)
        err = fan_mark(fd, prefix + mp, FAN_MARK_FILESYSTEM)
        how = "filesystem"
        if err:
            err2 = fan_mark(fd, prefix + mp, FAN_MARK_MOUNT)
            how = "mount" if not err2 else "FAILED(%s,%s)" % (err, err2)
        report.setdefault(typ, {}).setdefault(how, []).append(mp)
    return report


def cn_open():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
    try:
        s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 16 << 20)
    except OSError:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 << 20)
    s.bind((os.getpid(), CN_IDX_PROC))
    op = struct.pack("=I", PROC_CN_MCAST_LISTEN)
    cn = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(op), 0) + op
    s.sendto(struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, os.getpid()) + cn, (0, 0))
    s.setblocking(False)
    return s


def unit_of(pid):
    """The systemd unit of a process, from its cgroup: 'x.service', 'session-3.scope', ... or ''."""
    try:
        with open("/proc/%d/cgroup" % pid, encoding="ascii", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split(":", 2)
                if len(parts) == 3 and parts[0] == "0":
                    segs = [x for x in parts[2].split("/") if x]
                    for seg in reversed(segs):
                        if seg.endswith((".service", ".scope")):
                            return seg
                    return "/" + "/".join(segs) if segs else "/"
    except OSError:
        pass
    return ""


def argv_of(pid):
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            raw = fh.read(2048)
    except OSError:
        return None
    if not raw:
        return None
    return [a.decode("utf-8", "replace")[:200] for a in raw.rstrip(b"\0").split(b"\0")][:12]


def is_loader(path):
    """The dynamic loader: every dynamically linked program opens it right after itself."""
    name = os.path.basename(path)
    return name.startswith(("ld-linux", "ld-musl", "ld64.so", "ld.so")) or (name.startswith("ld-") and name.endswith(".so"))


def main():
    args = sys.argv[1:]
    out_path = args[args.index("--out") + 1]
    ready = args[args.index("--ready") + 1] if "--ready" in args else ""
    seconds = float(args[args.index("--seconds") + 1]) if "--seconds" in args else 0
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    me = os.getpid()

    fan = fan_open()
    marks = mark_all(fan, "--host-mounts" in args)
    nl = cn_open()
    parent, unit, pending = {}, {}, {}
    out = open(out_path, "w", encoding="utf-8")
    out.write(json.dumps({"start": time.time(), "marks": marks}) + "\n")
    out.flush()
    if ready:
        with open(ready, "w") as fh:
            fh.write("ready\n")
    poll = select.poll()
    poll.register(fan, select.POLLIN)
    poll.register(nl.fileno(), select.POLLIN)
    end = time.time() + seconds if seconds else 0

    def drain_fan():
        while True:
            try:
                buf = os.read(fan, 65536)
            except BlockingIOError:
                return
            except OSError as exc:
                if exc.errno == errno.EAGAIN:
                    return
                raise
            off = 0
            while off + META.size <= len(buf):
                elen, _vers, _res, _mlen, mask, fd, pid = META.unpack_from(buf, off)
                if elen < META.size:
                    break
                off += elen
                if mask & FAN_Q_OVERFLOW:
                    COUNT["fan_overflow"] += 1
                if fd >= 0:
                    try:
                        path = os.readlink("/proc/self/fd/%d" % fd)
                    except OSError:
                        path = ""
                    os.close(fd)
                    COUNT["fan"] += 1
                    if path and pid != me:
                        pending.setdefault(pid, []).append(path)

    def on_exec(tgid):
        COUNT["exec"] += 1
        # This exec's opens: the program (or the script and its interpreter),
        # then the dynamic loader. What comes after the loader belongs to a
        # later exec of the same process.
        paths = pending.get(tgid, [])
        take = []
        while paths and len(take) < 4:
            p = paths.pop(0)
            take.append(p)
            if is_loader(p):
                break
        if not paths:
            pending.pop(tgid, None)
        try:
            now = os.readlink("/proc/%d/exe" % tgid)
        except OSError:
            now = ""
        exe = next((p for p in take if not is_loader(p)), "")
        if exe:
            src = "fan"
            COUNT["path_fan"] += 1
        elif now:
            exe, src = now, "proc"
            COUNT["path_proc"] += 1
        else:
            src = "none"
            COUNT["path_none"] += 1
        if take and all(is_loader(p) for p in take):
            COUNT["loader_only"] += 1      # the program is not on a watched file system (memory, an unwatched mount)
        u = unit_of(tgid)
        how = "direct"
        if not u:
            u, how = unit.get(tgid, ""), "cached"
        if not u:
            p, how = parent.get(tgid), "parent"
            hops = 0
            while p and not u and hops < 20:
                u = unit.get(p) or unit_of(p)
                p = parent.get(p)
                hops += 1
        if u:
            unit[tgid] = u
        else:
            how = "none"
        COUNT["unit_" + how] += 1
        argv = argv_of(tgid)
        COUNT["argv" if argv else "argv_none"] += 1
        out.write(json.dumps({"t": round(time.time(), 3), "pid": tgid, "ppid": parent.get(tgid, 0),
                              "unit": u, "unit_how": how, "exe": exe, "src": src, "now": now,
                              "opened": take, "argv": argv}) + "\n")

    while not STOP and (not end or time.time() < end):
        poll.poll(500)
        # 1. take the process messages that are there now
        batch = []
        while True:
            try:
                batch.append(nl.recv(262144))
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno == errno.ENOBUFS:
                    COUNT["nl_overflow"] += 1
                    continue
                if exc.errno == errno.EAGAIN:
                    break
                raise
        # 2. every open-for-exec that belongs to one of them is older than
        #    its message: it is in the fanotify queue by now
        drain_fan()
        # 3. work through the messages
        for data in batch:
            off = 0
            while off + 16 <= len(data):
                nlen = struct.unpack_from("=I", data, off)[0]
                if nlen < 16 + 20 + 16 or off + nlen > len(data):
                    break
                ev = off + 16 + 20
                what, _cpu, _ts = struct.unpack_from("=IIQ", data, ev)
                if what == EV_FORK:
                    _ppid, ptgid, cpid, ctgid = struct.unpack_from("=iiii", data, ev + 16)
                    if cpid == ctgid:                      # a process, not a thread
                        COUNT["fork"] += 1
                        parent[ctgid] = ptgid
                        u = unit.get(ptgid)
                        if u is None:
                            u = unit_of(ptgid)
                            if u:
                                unit[ptgid] = u
                        if u:
                            unit[ctgid] = u               # a child starts in its parent's cgroup
                elif what == EV_EXEC:
                    pid, tgid = struct.unpack_from("=ii", data, ev + 16)
                    if pid == tgid and tgid != me:
                        on_exec(tgid)
                elif what == EV_EXIT:
                    pid, tgid = struct.unpack_from("=ii", data, ev + 16)
                    if pid == tgid:
                        COUNT["exit"] += 1
                        pending.pop(tgid, None)            # the process is gone: forget it
                        parent.pop(tgid, None)
                        unit.pop(tgid, None)
                off += (nlen + 3) & ~3
        if len(parent) + len(unit) + len(pending) > COUNT["max_pids"]:
            COUNT["max_pids"] = len(parent) + len(unit) + len(pending)
    out.write(json.dumps({"end": time.time(), "count": COUNT}) + "\n")
    out.close()
    print("exec_watch_lab: " + json.dumps(COUNT), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
