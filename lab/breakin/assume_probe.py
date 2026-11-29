#!/usr/bin/python3 -I
"""assume_probe.py - LAB ONLY. Run inside a sandboxed unit: what can it read?

Usage: assume_probe.py OUT.json [PID ...]
Prints sizes and counts only, never a file's content.
"""
import json
import os
import sys

HOST = "/proc/1/root"
out = {}


def tryit(name, fn):
    try:
        out[name] = fn()
    except Exception as exc:  # noqa: BLE001 - the answer is the error
        out[name] = "ERR %s %s" % (type(exc).__name__, str(exc)[:80])


def size(path):
    with open(path, "rb") as fh:
        return len(fh.read())


def listening():
    """inode -> local address, of every listening TCP socket."""
    found = {}
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name, encoding="ascii") as fh:
                lines = fh.read().split("\n")[1:]
        except OSError:
            continue
        for line in lines:
            part = line.split()
            if len(part) > 9 and part[3] == "0A":
                found[part[9]] = part[1]
    return found


tryit("host_authorized_keys_bytes", lambda: size(HOST + "/root/.ssh/authorized_keys"))
tryit("host_home_entries", lambda: len(os.listdir(HOST + "/home")))
tryit("own_home_entries", lambda: len(os.listdir("/home")))
tryit("own_root_ssh", lambda: len(os.listdir("/root/.ssh")))
tryit("host_shadow_bytes", lambda: size(HOST + "/etc/shadow"))
tryit("host_tmp_entries", lambda: len(os.listdir(HOST + "/tmp")))
tryit("own_tmp_entries", lambda: len(os.listdir("/tmp")))
tryit("mountinfo_lines", lambda: len(open("/proc/1/mountinfo", encoding="utf-8", errors="replace").read().split("\n")))
tryit("sessions", lambda: sorted(os.listdir("/run/systemd/sessions"))[:10])
tryit("dpkg_status_bytes", lambda: os.stat(HOST + "/var/lib/dpkg/status").st_size)
tryit("dpkg_info_files", lambda: len(os.listdir(HOST + "/var/lib/dpkg/info")))
tryit("host_crontabs", lambda: len(os.listdir(HOST + "/var/spool/cron/crontabs")))
tryit("host_top_folders", lambda: sorted(os.listdir(HOST + "/"))[:40])
tryit("listening_sockets", lambda: len(listening()))
tryit("write_own_folder", lambda: size("/run/lab-assume") if False else os.access("/run/lab-assume", os.W_OK))
tryit("write_etc", lambda: os.access("/etc", os.W_OK))
tryit("caps", lambda: [ln.strip() for ln in open("/proc/self/status", encoding="ascii") if ln.startswith(("CapEff", "CapBnd"))])

LISTEN = {}
try:
    LISTEN = listening()
except Exception:  # noqa: BLE001
    pass
for pid in sys.argv[2:]:
    def one(pid=pid):
        socks = []
        for fd in os.listdir("/proc/%s/fd" % pid):
            try:
                target = os.readlink("/proc/%s/fd/%s" % (pid, fd))
            except OSError:
                continue
            if target.startswith("socket:["):
                socks.append(target[8:-1])
        with open("/proc/%s/stat" % pid, encoding="ascii", errors="replace") as fh:
            ppid = fh.read().rsplit(") ", 1)[1].split()[1]
        return {"exe": os.readlink("/proc/%s/exe" % pid), "ppid": ppid, "sockets": len(socks),
                "listening_on": sorted(LISTEN[i] for i in socks if i in LISTEN)}
    tryit("pid_" + pid, one)

with open(sys.argv[1], "w", encoding="ascii") as fh:
    json.dump(out, fh, indent=1, sort_keys=True)
