#!/usr/bin/env bash
# lab/cage/run4.sh - LAB ONLY. Round 4 of the measurements for a cage around
# a web app: how does a system call that systemd's filter refuses get into the
# log? The cage's unit answers such a call with an error (EPERM), and that
# leaves no record. No web app here: a small program asks for calls that are
# not in @system-service, as an account of its own, under a list of its own.
#   V0   no filter: what the calls answer by themselves
#   V1   the cage's filter as it is (EPERM)
#   V2   V1 and SystemCallLog=~@system-service
#   V3   SystemCallLog=~@system-service alone (nothing refused: a try-out shape)
#   V4   the filter without an error number (the program is killed)
#   V9   V1 and SYSTEMD_LOG_SECCOMP=1 in the unit's own environment
#   V10  V1 and one call marked ":kill" (two spellings)
#   V5   V1 after ManagerEnvironment=SYSTEMD_LOG_SECCOMP=1 and a reload
#   V6   V1 after that and a re-execution of systemd
#   V7   node doing ordinary work with all of the cage's limits, after V6: how
#        many records does a healthy program make?
#   V8   after V6: what other services write when they are started again
# Nothing here is the real thing. GITHUB-HOSTED RUNNERS ONLY, as root.
# Results: /tmp/lab-cage/out.
set -u
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "ERROR: GitHub-hosted runners only: this changes systemd's own settings on the machine it runs on" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
NODE=${1:?usage: run4.sh /full/path/to/node}
[ -x "$NODE" ] || { echo "ERROR: no node at $NODE" >&2; exit 2; }
W=/tmp/lab-cage
OUT=$W/out
D=/opt/lab-sc
rm -rf "$W" "$D"
mkdir -p "$OUT" "$D"
say() { printf '\n== %s\n' "$*"; }
umask 022

say "0 the machine"
export DEBIAN_FRONTEND=noninteractive
command -v auditctl >/dev/null 2>&1 || apt-get install -y -q auditd >/dev/null 2>&1
systemctl start auditd 2>/dev/null
{
  echo "kernel: $(uname -r)"
  echo "systemd: $(systemctl --version | head -n 1)"
  echo "node: $("$NODE" -v) at $NODE"
  echo "apparmor: enabled=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)"
  echo "seccomp actions the kernel may log: $(cat /proc/sys/kernel/seccomp/actions_logged 2>/dev/null)"
  echo "auditd: $(systemctl is-active auditd 2>/dev/null); $(auditctl -s 2>/dev/null | grep -E '^(enabled|pid|lost) ' | tr '\n' ' ')"
} | tee "$OUT/facts.txt"

useradd --system --no-create-home --shell /usr/sbin/nologin lab-sc
cat >/etc/apparmor.d/lab-sc-cage <<'EOF'
abi <abi/3.0>,
include <tunables/global>
profile lab-sc-cage flags=(attach_disconnected) {
  include <abstractions/base>
  network,
  unix,
  signal,
  / r,
  /** rwlkmix,
}
EOF
apparmor_parser -r /etc/apparmor.d/lab-sc-cage && echo "the list lab-sc-cage is loaded"

cat >"$D/probe.py" <<'EOF'
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
def call(name, nr, *args):
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args])
    e = ctypes.get_errno()
    print("%s=%s" % (name, r if r >= 0 else errno.errorcode.get(e, e)), end=" ", flush=True)
call("getpid", 39)
call("mount", 165, 0, 0, 0, 0, 0)
call("swapon", 167, 0, 0)
call("bpf", 321, 0, 0, 0)
call("kexec_load", 246, 0, 0, 0, 0)
call("ptrace", 101, 0x4206, 0, 0, 0)
call("sysfs", 139, 3)
call("sysfs", 139, 3)
print("end")
EOF
cat >"$D/work.js" <<'EOF'
// ordinary work of a web app: a server, a request, files, names, a helper thread, another program
const http = require('http'), fs = require('fs'), dns = require('dns'), zlib = require('zlib'), crypto = require('crypto');
const { Worker } = require('worker_threads'), cp = require('child_process');
const srv = http.createServer((q, s) => s.end(zlib.gzipSync(crypto.randomBytes(2000)))).listen(0, '127.0.0.1', () => {
  http.get({ host: '127.0.0.1', port: srv.address().port }, (r) => { r.resume(); r.on('end', () => {
    fs.writeFileSync('/tmp/lab-work.txt', 'x'); fs.readdirSync('/tmp'); fs.unlinkSync('/tmp/lab-work.txt');
    fs.promises.readFile('/etc/hostname').catch(() => {}).then(() => dns.lookup('localhost', () => {
      new Worker('require("fs").statSync("/")', { eval: true }).on('exit', () => {
        let ran = 'ran'; try { cp.execFileSync('/usr/bin/true'); } catch (e) { ran = 'not run: ' + e.code; }
        console.log('work done; another program: ' + ran); srv.close();
      });
    }));
  }); });
});
EOF
chmod -R a+rX "$D"

# records SINCE: the SECCOMP records since that second, from the audit log and the kernel's log
records() {
  {
    [ -f /var/log/audit/audit.log ] && awk -v t="$1" '/type=SECCOMP/ { if (match($0, /audit\([0-9]+/)) { if (substr($0, RSTART + 6, RLENGTH - 6) + 0 >= t) print } }' /var/log/audit/audit.log
    journalctl -k --since "@$1" --no-pager -o cat 2>/dev/null | grep -E 'type=1326'
  } 2>/dev/null
}
# one line per kind: count, system call number, code, signal, program, label
kinds() {
  sed -E 's/.*subj=("[^"]*"|[^ ]+).*comm=("[^"]*"|[^ ]+).*sig=([0-9]+).*syscall=([0-9]+).*code=(0x[0-9a-f]+).*/call \4 code \5 sig \3 by \2 label \1/' "$1" | sort | uniq -c | sort -rn | head -n "${2:-12}" | sed 's/^/    /'
}
CMD=(/usr/bin/python3 -I "$D/probe.py")
variant() { # NAME [systemd-run options...]
  local name=$1 t0 out rc
  shift
  t0=$(date +%s)
  sleep 1
  out=$(timeout 60 systemd-run --quiet --wait --pipe --collect -p User=lab-sc -p NoNewPrivileges=yes -p AppArmorProfile=lab-sc-cage -p SystemCallArchitectures=native "$@" "${CMD[@]}" 2>&1)
  rc=$?
  sleep 2
  records "$t0" >"$OUT/$name.records"
  printf '%s: rc=%s; it said: %s\n' "$name" "$rc" "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-260)"
  printf '  records: %s\n' "$(wc -l <"$OUT/$name.records")"
  kinds "$OUT/$name.records"
  printf '%s\t%s\t%s\n' "$name" "$rc" "$(wc -l <"$OUT/$name.records")" >>"$OUT/results.tsv"
}
F=(-p SystemCallFilter=@system-service -p SystemCallErrorNumber=EPERM)

say "1 one unit at a time (the program asks for: getpid mount swapon bpf kexec_load ptrace sysfs sysfs)"
variant V0-no-filter
variant V1-filter-eperm "${F[@]}"
variant V2-filter-eperm-and-log "${F[@]}" -p "SystemCallLog=~@system-service"
variant V3-log-only -p "SystemCallLog=~@system-service"
variant V4-filter-kill -p SystemCallFilter=@system-service
variant V9-unit-environment "${F[@]}" -E SYSTEMD_LOG_SECCOMP=1
variant V10a-one-call-kill "${F[@]}" -p "SystemCallFilter=sysfs:kill"
variant V10b-one-call-kill-deny "${F[@]}" -p "SystemCallFilter=~sysfs:kill"
echo "a raw record of V4, to see its fields:"
head -n 1 "$OUT/V4-filter-kill.records" | cut -c1-420

say "2 systemd's own setting: ManagerEnvironment=SYSTEMD_LOG_SECCOMP=1"
mkdir -p /etc/systemd/system.conf.d
printf '[Manager]\nManagerEnvironment=SYSTEMD_LOG_SECCOMP=1\n' >/etc/systemd/system.conf.d/90-lab-seccomp-log.conf
systemctl daemon-reload
sleep 2
variant V5-global-after-reload "${F[@]}"
t_re=$(date +%s)
systemctl daemon-reexec
echo "re-execution: rc=$?"
sleep 5
echo "systemd after it: $(systemctl is-system-running 2>/dev/null); in its environment: $(tr '\0' '\n' </proc/1/environ | grep -c '^SYSTEMD_LOG_SECCOMP=1$')"
variant V6-global-after-reexec "${F[@]}"
echo "a raw record of V6, to see its fields:"
head -n 1 "$OUT/V6-global-after-reexec.records" | cut -c1-420
variant V6c-global-log-only -p "SystemCallLog=~@system-service"

say "3 a healthy program with all of the cage's limits, after the setting (V7)"
CAGE=(-p CapabilityBoundingSet= -p AmbientCapabilities= -p ProtectHome=yes -p PrivateTmp=yes -p PrivateDevices=yes
  -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes -p ProtectControlGroups=yes
  -p ProtectClock=yes -p ProtectHostname=yes -p ProtectProc=invisible -p ProcSubset=pid -p RestrictNamespaces=yes
  -p RestrictSUIDSGID=yes -p RestrictRealtime=yes -p LockPersonality=yes
  -p "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK" -p UMask=0077 -p ProtectSystem=full)
CMD=("$NODE" "$D/work.js")
variant V7-node-work "${F[@]}" "${CAGE[@]}"
CMD=(/usr/bin/python3 -I "$D/probe.py")
variant V7b-probe-all-limits "${F[@]}" "${CAGE[@]}"

say "4 what other services write after the setting, when they are started again (V8)"
t0=$(date +%s)
sleep 1
for u in systemd-resolved systemd-timesyncd systemd-journald systemd-udevd; do
  systemctl is-active "$u" >/dev/null 2>&1 && { systemctl restart "$u"; echo "started again: $u (rc=$?)"; }
done
sleep 15
records "$t0" >"$OUT/V8-other-services.records"
echo "records in 15 seconds: $(wc -l <"$OUT/V8-other-services.records")"
kinds "$OUT/V8-other-services.records" 20
records "$t_re" >"$OUT/all-since-reexec.records"
echo "all records since the re-execution: $(wc -l <"$OUT/all-since-reexec.records"); by program:"
sed -E 's/.*exe=("[^"]*"|[^ ]+).*/\1/' "$OUT/all-since-reexec.records" | sort | uniq -c | sort -rn | head -n 12 | sed 's/^/    /'
echo "failed units now: $(systemctl --failed --no-legend --plain | awk '{ print $1 }' | tr '\n' ' ')"
say "done"
