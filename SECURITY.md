# Security policy

auto_sec is a hardening tool. A flaw in it does not just affect this repository — it
affects every server someone pointed it at. Reports are taken seriously and credited.

## Reporting a vulnerability

**Please do not open a public issue for a vulnerability.**

Use GitHub's private reporting: **Security → Advisories → Report a vulnerability** on
[this repository](https://github.com/pythonistastic/auto_sec/security/advisories/new).
That channel is private until a fix ships.

Useful things to include, in rough order of value:

- The file and line, and the variable or input involved.
- A concrete malicious value and what it achieves (root execution? file write? lockout?).
- Whether it needs operator-supplied input, or input an attacker can influence from a
  managed server.
- The OS and `ansible-core` version you saw it on.

You will get an acknowledgement within a few days. auto_sec is a personal research project
with one maintainer, not a production service, so please don't expect enterprise response
times — but security reports go to the front of the queue.

## What counts as a vulnerability here

In scope, roughly in order of severity:

- **Code execution** — any path where a variable's value becomes part of a command. The
  high-risk sinks are Jinja interpolation into `shell:` or into a `.j2` that renders a
  script, and argv splitting in `command:` that injects an extra flag.
- **Privilege escalation** — anything that lets a lower-privileged user on a managed host
  reach root, especially *through* auto_sec's own scheduled jobs.
- **Backup compromise** — anything that changes who can decrypt a backup, lets a managed
  host destroy or hide backup history, or causes a restore to silently produce the wrong
  data.
- **Lockout** — a change that can leave an operator unable to reach their own server, or
  that writes a config whose effect differs from what it reports.
- **A button that is not yours (0.9)** — any way to make the acting program act without
  a press from an account that may press, to make a button do something other than its
  alert said, or to make it stop a unit or lock a key that the never-stop list and the
  quiet keys protect. See "What the buttons read, write and do" below.
- **A way out of the cage (0.10)** — a caged app in refuse mode that can start a program
  that is not on its list or write outside its folders, or a way to lead the helper or
  the way back (`-e cage_remove`) to a file outside the app's folders. The app reading
  its own secrets is not one: see "What the cage reads, writes and does" below.
- **Secret disclosure** — tokens or keys reaching logs, `ps`, world-readable files, or a
  client-facing report.
- **False assurance** — the tool, or the generated client report, claiming a control is
  active when it is not. This is treated as a security bug, not a cosmetic one, because
  the report is relied upon.

Out of scope: findings that require the operator to deliberately attack their own
infrastructure with values only they can set, *unless* the same path can be reached by
data read from a managed host. That distinction matters a lot here — see below.

## A note on trust boundaries

Most variables in `host_vars` are typed by the operator, so a malicious value is
self-inflicted and low-risk. That changes the moment a value is **derived from a managed
server** (a hostname read from a config file, a package name, a domain from an nginx
vhost). Then an attacker with limited access to that server can influence a value that
auto_sec later runs as root.

Therefore: **facts collected from a managed host must never be promoted into variables
automatically.** They may be displayed to the operator; a human types the value. Treat any
report that crosses this boundary as high severity.

Likewise, anything auto_sec *reads* from a host — log lines, process names, file names,
CVE descriptions — is untrusted data, never instructions.

### What the SSH role reads from the host (0.4.0)

Role 02 reads a lot from the managed host before it changes SSH: `sshd -T` and `sshd -t`
output, `systemctl` state, `ss`, the journal, file times, `id -un` and `$SSH_CONNECTION`.
All of it is **only compared, displayed, or used to refuse a run**. None of it becomes a
variable value, a file's content, or part of a command, with **one documented exception**:

- **The controller's IP address (`_ssh_controller_ip`).** It is the first field of
  `$SSH_CONNECTION`, as seen on the managed host. It is used in two places:
  - in remote mode, and only when fail2ban's `sshd` jail is active, as one argument to
    `fail2ban-client set sshd addignoreip <ip>`. That stops the run's own login tests from
    getting the operator banned;
  - as the `addr=` field of `sshd -T -C user=...,host=...,addr=<ip>,lport=...`, so that
    `Match Address` blocks are evaluated for the address you really connect from.
    `sshd -T` only prints settings; it changes nothing.
- It must match a strict IPv4/IPv6 pattern first. Anything else, and any loopback
  address, becomes empty: then no ignore is added, and `sshd -T` gets the placeholder
  `192.0.2.1` (TEST-NET-1) instead.
- It is passed as a separate argv item (to `sh -c '...' sh <ip>` as `"$1"`, or directly),
  never pasted into a command line.
- The fail2ban ignore lasts only while the run is going. It is removed again in the
  role's `always:` section, and by the undo guard's revert if the run dies. auto_sec
  writes the address to disk in two places only, both root-only:
  - `/run/auto-sec/f2b-ignore` (tmpfs), while the ignore is in place. If a run is
    interrupted before its `always:` section, the next run reads this file **on the
    host**, checks that it holds a plain address, removes that ignore with
    `fail2ban-client set sshd delignoreip`, and deletes the file. The address never
    goes back into Ansible. An address that also appears in fail2ban's own config
    files is left alone.
  - the guard's pending state (`/var/lib/auto-sec/ssh-guard/`), from the moment the
    undo is armed, so that a revert can remove the ignore. It is deleted when the
    change is kept or undone.
- It is never written to fail2ban's config files, host_vars or the report, and it is
  never used to unban anyone. Like any SSH client address, it does appear in logs on the host:
  sshd's auth log, and the "Invoked with" lines that Ansible modules write to the
  journal (the `fail2ban-client`, guard `arm` and `sshd -T` arguments).
- Worst case: a host that is already compromised can lie in `$SSH_CONNECTION`. Then
  fail2ban on **that same host** ignores some address for a few minutes. That gives an
  attacker nothing they did not already have.

Persistent fail2ban exceptions come only from values the operator types:
`office_static_ip` and `fail2ban_ignore_ips`.

Shell snippets that run **on the host** may use the host's own file names there: the
preflight check "were the SSH files changed after sshd last loaded them?" runs `stat`
on every file that sshd's own trace (`sshd -t -ddd`) says it reads. Those names are
only printed back and compared; they never become an Ansible value, a file's
content, or an argument that Ansible builds.

### What role 01 reads from the host (0.5.0)

Before it changes the update settings, role 01 reads `apt-config dump`, the files in
`/etc/apt/apt.conf.d` (through apt itself, on a copy), `dpkg-query`, dpkg's and ucf's
checksums of `50unattended-upgrades`, `/var/run/reboot-required`, `hostnamectl`,
`timedatectl`, `ss` (ports 25, 465 and 587), the names in `/etc/cron.d`,
`/var/spool/cron/crontabs` and `systemctl list-timers`, `/etc/hosts`, cloud-init's
`preserve_hostname`, and apt's simulation of the package install
(`apt-get -s --no-install-recommends install <missing packages>`). All of it is
**only compared, displayed, or used to refuse a run**, with these documented uses:

- **Whether unattended-upgrades is installed.** With
  `unattended_upgrades_enabled: auto`, a package that was removed on purpose (dpkg
  state `rc`) is not installed again. auto_sec never writes an `APT::Periodic` line in
  this mode: the package's own `20auto-upgrades` holds the switch. Only
  `unattended_upgrades_enabled: true` writes the two lines, as fixed text (`"1"`); no
  value read from the host is written.
- **Which packages to install, and whether to refuse.** The package names are role
  constants. apt's simulation is only parsed for `Inst <package> [<installed version>]`
  (an upgrade) and `Remv` lines; any of them refuses the run unless
  `-e apt_full_upgrade=true` is given. Their names and versions are shown after a
  strict pattern, with braces replaced.
- **The one exception for file content: the 0.1–0.4 restore, only with
  `-e apt_migrate_unattended_upgrades=true`.** When
  `/etc/apt/apt.conf.d/50unattended-upgrades` is byte for byte the file auto_sec
  0.1–0.4 wrote (a SHA-256 fixed in the role), role 01 copies the distro's own
  `/usr/share/unattended-upgrades/50unattended-upgrades` over it, and only after that
  copy's MD5 matched dpkg's record (`/var/lib/dpkg/info/unattended-upgrades.md5sums`).
  Without the switch the run refuses and shows what the restore would change. The
  content is the package's own file, checked against the package's own record;
  role 02's migration back to the stock `sshd_config` is the precedent. The old file
  is kept in `/var/lib/auto-sec/backup/` (directory 0700, file 0600).
- **The current timezone as a command argument.** To show how a timezone change moves
  the clock, the host's current timezone (from `timedatectl`, after it matched a
  strict pattern) is passed as one argv item to `TZ=$1 date +%z` on the host. The
  output is only displayed.
- Names shown in messages (cron files, timers, packages, the hostname, the timezone)
  must match a strict pattern first, or they are not shown. In apt values, `${macro}`
  becomes `<macro>` and any other brace becomes `?` before Ansible uses them, so a
  value can never be read as a Jinja template.
- The trial run copies `/etc/apt/apt.conf.d` to `/run/auto-sec/apt-sim` (tmpfs, root
  only) and removes it again.

### What role 03 reads from fail2ban (0.5.0)

Role 03 runs its helper `auto-sec-f2b-check` (Python standard library) as root with
`python3 -I`, as one argv list without a shell. The helper copies `/etc/fail2ban` to
`/run/auto-sec/f2b-sim` (tmpfs, root only, removed at the end of every trial) and asks
fail2ban's own config reader (`fail2ban-client -d`, `-t`, `-vvv`) and the running
server (`fail2ban-client status` and `get`) what the files and the server mean. On the
host it passes the jail names that the server reports to `fail2ban-client get`; like
the SSH file names above, they never become an argument that Ansible builds. Role 03
also reads `dpkg-query` and `systemctl`.

`00-autosec.conf` is rendered from the operator's variables only: **nothing read from
the host becomes part of it.** The helper's findings are used only:

- to refuse a run (fail2ban's config does not load; auto_sec's values would change a
  jail of the operator's; a file read before auto_sec's sets the same value; the
  running server differs from its files; a file with auto_sec's name that auto_sec
  did not write; a migration would make a jail stop ignoring an address), or to warn
  (for example: the database is off, so restarting the `sshd` jail releases its
  bans);
- to be shown: in the run's output, and as one line of the client report (role 10):
  the `sshd` jail's effective `maxretry`, `findtime` and `bantime` and the names of
  the files they come from;
- to decide whether fail2ban is reloaded (only when its effective config changes) and
  whether its `sshd` jail is restarted with `fail2ban-client reload --restart sshd`
  (only when that jail's port or action changes);
- with `-e fail2ban_migrate_jail_local=true` only: to decide whether `jail.local` is
  exactly the file auto_sec 0.1–0.4 wrote (fixed text; only the port number and the
  ignore list may differ). Only then is it moved to `/var/lib/auto-sec/fail2ban/`
  (directory 0700, file 0600), after the copy's checksum matched. If the change then
  fails, the rollback copies that backup back to `jail.local`: the operator's previous
  file, unchanged.

Every string in the helper's output has `{` and `}` replaced by `?`, so host text can
never be read as a Jinja template. During a run, `/run/auto-sec/f2b-prev` (root only)
keeps the previous `00-autosec.conf` for the rollback, and is removed at the end.

### What the slow-scanner jails read from fail2ban (0.6.1)

With `fail2ban_slow_scanners: true`, role 03 runs the same helper for its two more
files (`jail.d/00-autosec-slow.conf`, `fail2ban.d/00-autosec.conf`). The helper also
reads the server's own settings from `fail2ban-client -d` (log target, `dbpurgeage`),
`fail2ban-client get dbpurgeage`, each jail's ban list (`get <jail> banip --with-time`)
and the PID file that `fail2ban-client -v ping` names. As before, what it finds is
shown, compared, or used to refuse. **Two documented exceptions** decide what is
written:

- **A yes or no: is the `recidive` section written?** The file is rendered from the
  operator's variables with and without that section. The helper says which one fits
  the host: without it when the operator has an enabled `recidive` jail, when fail2ban
  does not log to a file the jail reads, or when its ban action is another firewall
  tool than the `sshd` jail's. No text from the host enters the file. The value must
  be a plain true or false before it is used.
- **One number: the seconds of `dbpurgeage`.** It is the largest of the operator's
  `fail2ban_slow_dbpurgeage`, the longest ban time and findtime of any jail in
  fail2ban's own reading of its config, and the `dbpurgeage` the server has without
  auto_sec's file. So a jail of the operator's can raise it. It is written as the one
  value of `fail2ban.d/00-autosec.conf` and passed as one argv item to
  `fail2ban-client set dbpurgeage <seconds>`. Before that it must match
  `^[1-9][0-9]{0,9}$` and be at most 100 years. The helper does not count a time
  above ten years. The plan id covers the operator's minimum and the rule; the
  number itself is in the plan's notes. Worst case: a host that is already
  compromised makes its own fail2ban remember bans for another time.
- **The plan still holds at the write (M03-F1).** The trial runs again right before
  the write. If it would then add or drop the `recidive` section, write a file, set
  `dbpurgeage` or reload, and the plan did not list that, the run stops.
- The files' other values are the operator's variables. The `%(sshd/...)s` references
  in the jail file are fixed text that fail2ban resolves itself.
- The controller's address (`_ssh_controller_ip`, the existing exception above) is
  passed as `--controller-ip` for comparison only: is it in the new jails' ignore
  lists? It never becomes part of a file.
- The ban lists and the PID from before the reload stay on the host, in
  `/run/auto-sec/f2b-prev/snapshot.json` (root only, removed at the end). Only counts
  come back to the controller. If a ban is missing after the reload, the run fails
  and shows the jail and up to 50 of the missing addresses.

### What 0.6 reads from the host

0.6 adds more read-only checks. Unless a point below says otherwise, what they read is
**only compared, shown, or used to refuse a run**. Text from the host is shown only after
a strict pattern check or a filter (printable ASCII, braces replaced by `?`).

- **Old detectors (R00-3, before fact gathering).** A `stat` of
  `/opt/watcher/watcher.conf`; when it exists, `grep -Eq` for a `mode = active` line and
  `systemctl is-active` of three units. The file holds the Telegram bot token: grep
  returns only yes or no, so nothing of it leaves the host. Unit states are compared with
  fixed words. Root's crontab is searched with `grep -Fxq` for one fixed line (yes or no).
- **Audit rule files (W08-1).** The content of `90-autosec.rules` and `hardening.rules`
  in `/etc/audit/rules.d` (regular files, at most 4096 bytes) is read to the controller
  only to compute a SHA-256 (with the `authorized_keys` line normalized) and compare it
  with two fixed values. Only the file name is shown.
- **Account and sudo (role 01).** `getent passwd <deploy_user>` (the shell is shown only
  if it matches a strict pattern), the `stat`, SHA-256 and first line of
  `/etc/sudoers.d/<deploy_user>` (compared with fixed values), `visudo -c` (its first
  error line is shown), and the sudo scan (`file:line` of lines that name the account or
  its groups, shown). **One documented exception:** the account's group names from
  `id -nG` are passed back to the same host, each as one argv item, to the sudo scan
  (`roles/01-base/files/autosec-sudo-scan`). The scan uses a name in its `grep` pattern
  only after it matched `^[a-z_][a-z0-9_-]{0,31}$`; any other name stops the run
  (R01-A3). The account's uid and gids from `id -u` and `id -G` go the same way, only as
  digits (anything else is dropped), so the scan also finds `#<uid>` and `%#<gid>` rules.
  The groups and numbers decide only whether auto_sec refuses; they never reach a file.
- **Kernel settings (role 01).** `/etc/sysctl.conf` is read for a count of setting lines
  and whether 0.1–0.5's seven lines are there (N01-K1, N01-K2).
- **Root's password and cloud-init (role 01, since 0.6.1; notes N01-R1 and N01-R2).** A
  script on the host (`roles/01-base/files/autosec-rootpw-scan`) looks at root's line in
  `/etc/shadow` and prints two things: one of three fixed words (usable, locked, empty)
  and the day of the last change, as a number. The password hash never leaves the host:
  it is in no registered variable, log or message. The script also prints when
  cloud-init's password step ran: the seconds in each
  `/var/lib/cloud/instances/*/sem/config_set_passwords` (or that file's time), and, from
  `/var/log/cloud-init.log` and its rotated copies, the days of that step's lines with one
  of two fixed words (it ran; it named root). Every line is used only after a strict
  pattern check (the fixed words, numbers, dates). The dates are shown in the plan's
  notes and in the report; nothing else is, and nothing reaches the server.
- **Packages (`roles/autosec-apt`).** `dpkg-query` states, `apt-get -s` output (only
  `Inst` and `Remv` lines count; names are shown after a pattern check) and the names of
  units with `NeedDaemonReload=yes` (shown after a pattern check). Package names come
  from role constants only.
- **ufw (role 03).** On an active ufw: `ufw status verbose` and `ufw show added`, compared
  with your `firewall_inbound` and shown. When ufw is off and you chose
  `firewall_state: enabled`, the turn-on helper (`auto-sec-ufw-turnon`, Python standard
  library, run with `python3 -I`) also reads `/etc/default/ufw`, ufw's rule files and its
  `IPT_SYSCTL` file, the live values under `/proc/sys`, the listening sockets in
  `/proc/net/{tcp,tcp6,udp,udp6}`, process names from `ss` (shown after filtering to
  `[A-Za-z0-9._-]`), `/sys/class/net/*/uevent` and `systemctl` states. All of it refuses
  or is shown. The rules auto_sec adds are built from your variables only (`--want`); the
  helper only says which are already there. The controller's address
  (`_ssh_controller_ip`, the existing exception above) is passed as `--controller-ip` for
  comparison only (does a rule admit it?); it never becomes part of a rule.
- **Layers 04-07 and 11 (plans).** Each file auto_sec would write is classified on the
  host as absent, auto_sec's (header), the package's own (role 04: md5 against dpkg's
  conffile record), 0.1–0.5's exact file, or yours; one word per file comes back. Role 11
  compares SHA-256 values with fixed hashes. Role 04 shows the default-route interface as
  a hint only; `fwknop_pcap_intf` is always typed by you. Role 05 also reads the uid and
  shell of an account `app` and the owner of `app_dir`, compared with fixed values and
  shown only after a pattern check (R05-3, R05-4).
- **Role 02's plan.** Whether each key is already in its account's `authorized_keys`
  (exit code only, as in role 02 main).
- **The plan (role 00).** The plan id is computed only from your values and constant
  names, including the names of the packages this run would install (role constants;
  the host decides only which of them are missing). Host details appear only in the
  plan's notes, which are shown and not hashed.
- **The report (role 10), a documented exception for file content.** The output of
  `ufw status verbose` and `fail2ban-client status` is written into the report, after it
  is filtered (printable ASCII, a backtick becomes `'`, braces become `?`). The report is
  a file for you, written only on the controller (`reports/`, 0600), never on the server
  and never read by auto_sec again. (0.8 adds two more texts from the server to the
  report, under the same filter: what the break-in watcher learned and the watched
  places that changed. See "What break-in alerts read and write" below. 0.9 adds one
  more: the last 10 lines of what the buttons did. See "What the buttons read, write and
  do" below. 0.10 adds a line about the cage, made of fixed words: see "What the cage
  reads, writes and does".)

### What login alerts read and write (role 08, 0.7)

There are two sides: what a run reads, and what the installed program does on the server
afterwards. With `detection_enabled: false` a run reads only the first item below (are
files of auto_sec's login alerts on this server?) and, if they are, the second (their
status). Everything else is read only with `detection_enabled: true` or
`-e detection_remove=true`.

**What a run reads.** All of it is **only compared, shown, or used to refuse a run**.
None of it becomes a variable value, a file's content or part of a command. There is no
exception here.

- **auto_sec's own files.** One shell command on the host looks at each path role 08
  would write: absent, a file (its SHA-256, and a yes or no: does it carry auto_sec's
  header line), a folder (mode and owner), a link (does it point at auto_sec's unit, yes
  or no), or something else. It also lists unit files with auto_sec's names in other
  unit folders. `/etc/auto-sec/detect.conf` holds the Telegram token: only its SHA-256
  and the yes or no about its first line come back, never a line of it. The checksums
  are compared with the files this run would write, and again right before the write
  (M08-1). Paths are shown after a filter.
- **The status of detection.** When the program and its settings are auto_sec's own
  files, the run asks the installed `auto-sec-detect status --json`. Of the answer it
  takes two fixed words (`on`, `dead`; `hook+journal`, `journal`), a yes or no, a number,
  and one line of text. The line is shown in the plan's notes and the report after the
  usual filter (printable ASCII, braces replaced by `?`, 300 characters). That program
  runs as root on the server, and whoever is root there can change it; its answer is
  treated like any other host data.
- **The trial of the PAM change.** A helper (`roles/08-detection/files/auto-sec-pam-check`,
  Python standard library, sent with every run and started as `python3 -I -c`) copies the
  five common PAM files, pam-auth-update's records (`/var/lib/pam/*`) and the profiles
  (`/usr/share/pam-configs/*`) into a scratch folder (`/run/auto-sec/det-sim`, tmpfs,
  root only, removed again). There it runs the host's own `pam-auth-update --root <copy>`
  with a debconf database of the trial's own, so nothing under `/etc`, `/var/lib/pam` or
  debconf's database is written. Two guards hold that promise. pam-auth-update ignores an
  option it does not know, so one without `--root` would run the "trial" on the real
  files: the helper first reads the tool for that option and starts nothing when it is
  missing (R08-P3). And it takes the checksums of the real files before the first trial
  and after the last one; a difference stops the run (R08-P7). What comes back: yes/no
  answers, fixed words, SHA-256 values, file names from a fixed list, and a few lines of
  PAM files and of pam-auth-update's output. Those lines are filtered and appear only in
  refusal messages
  (R08-P4, R08-P5). The checksums are compared with the files after the real change
  (M08-3). The helper also reads the files in `/etc/pam.d` to answer one question (R08-P6,
  "PAM's environment" below); only the names of the services it found come back,
  filtered.
- **debconf's database, at the real change only.** `pam-auth-update` keeps its answer
  (the list of enabled profiles) in debconf's database, as it does for every package. So
  the real change adds auto_sec's profile to that list, and the removal takes it out
  again. The automatic undo puts files back, not this note: after an undo the note does
  not match the files until pam-auth-update runs again. pam-auth-update decides from the
  PAM files and its records in `/var/lib/pam`. It falls back on the note only when it
  cannot match those two (hand edits) and someone runs it with `--force`; auto_sec never
  does.
- **The PAM files' checksums from before the install.** They are written on the host
  (`/var/lib/auto-sec/detect/pam-before.json`, root only) and never come back. At a
  removal the helper compares them on the host; one of three fixed words and file names
  from the fixed list come back.
- **Unit states** of auto_sec's own units (compared with `active`), and the names of
  units with unloaded edits (R08-5; shown after a pattern check).
- **Webmin.** When `/etc/webmin/miniserv.conf` exists, a `sed` on the host takes two
  values out of it, each only if it matches a strict pattern (`syslog=0|1`,
  `pam=<name>`). They decide the wording of a note (N08-4). No other line of the file is
  read into the run.
- **The test message.** `auto-sec-detect test` prints an id (shown only if it is eight
  hex digits), yes or no, and an error word (letters, digits and spaces only).

**What the run writes on the server** is in the plan before the first file is written.
Every value in those files comes from your variables (checked for shape: account names,
fingerprints, a time) or from role constants.

**Where the token lives.** `/etc/auto-sec/detect.conf`, mode 0600, owner root, and
nowhere else on the server for good. One more place holds it for a moment: every run
with `detection_enabled: true`, also plan only and `--check`, writes the settings file
once into a scratch folder on the server (`/run/auto-sec/det-sim`, tmpfs, root only), to
compare its checksum with the file that is there, and removes it again right after (a
run that loses its connection at that moment leaves it there until the next run or a
reboot). So the token reaches a server as soon as a run plans login alerts for it, before
your OK for the change. The tasks that write it have `no_log`. The sender builds the Telegram
address from it in memory; it is in no command line, no log line and no message. A
failed send logs only an error word. Removal deletes the file.

**The login hook** (`/usr/local/sbin/auto-sec-login-hook`, run by PAM as root when a
login session opens).

- It writes one file, `h.<random id>.ev`, into `/var/spool/auto-sec/events` (0700 root):
  the PAM service, the account, the asking account, the terminal and the remote host as
  PAM gives them; the process id and real user id of the program that opened the
  session; the audit session id and login uid. It reads five small files under `/proc`
  for that. No password, no environment, no command.
- It runs no other program and opens no network connection. It cannot fail a login: the
  PAM line is `optional`, has a 1-second limit, and the script exits 0 whatever happens.
- The values are not checked by the hook. Each ends with a NUL byte, so a value with
  quotes or newlines cannot change the format. The sender checks every value.
- Only root can write into the queue. A program that an ordinary account runs through
  PAM runs the hook as that account, which cannot write there. So an ordinary account
  cannot forge a hook event.
- **PAM's environment.** `pam_exec` starts the hook with PAM's environment, and for a
  real login the hook runs as root (the line has `seteuid`, so that `su` can write into
  the root-only queue). So nothing a user chose may be in that environment. On stock
  Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13 nothing is: in each release's own
  `login`, `su` and `sudo-i` files, `pam_env` reads only system files before the common
  session lines, and `sshd` reads a user's `~/.pam_environment` (where the release still
  does, `user_readenv=1`) only after them. The trial helper reads the files in
  `/etc/pam.d` for exactly this, and the run refuses to add the hook when a service
  reads a user's own environment file earlier (R08-P6), in the preflight and again right
  before the change. It is checked at every run with the hook, not between runs: a PAM
  file changed that way later is found by the next run, not by the checker.

**The journal reader, and how log text is trusted.** Log lines are untrusted text: a
client chooses parts of them (an account name, a host name, a command line).

- The reader asks the journal only for lines whose **program path** (`_EXE`) is one of a
  fixed list (`sshd`, `sshd-session`, `login`, `su`, `sudo`). journald sets that field
  itself; the sender of a line cannot. A line that only claims to be from sshd (through
  `logger`, for example) is not read. For `sshd` and `login` the line must also come from
  a root process, so a copy of sshd that an ordinary account starts is not read. Webmin's
  line is read by its name (`webmin`, `usermin`) and only from a root process.
- Each line must match one strict pattern from start to end. Every value is cut to
  printable characters and a fixed length before it is stored or sent.
- sudo's line holds the working folder and the command, which the user chose. A line
  with more than one ` ; USER=` or ` ; COMMAND=` cannot be read safely: the message then
  says exactly that, and names no target account. Of a command only the program's name
  is used, and only to decide "is it a shell". Arguments are never stored or sent by
  login alerts. (Break-in alerts, 0.8, do show commands: see the next section.)
- An event from the journal and an event from the hook belong to one login when they
  carry the same process id, which comes from journald and from `/proc`, not from the
  line's text.
- No value from a log line or from PAM is ever run, used as a path, or put into a
  command. Values end up in exactly one place: the text of a Telegram message to your
  own chat.

**What an attacker with an ordinary account can do:** make noise (a real login is a real
alert) and nothing more that we know of. **What root on the server can do:** everything,
including switching the alerts off; the "watcher stopped" message and the checker make
that visible only if the attacker does not also block them. Login alerts are not a
defence against root.

### What break-in alerts read and write (role 08, 0.8)

Break-in alerts are off unless `detection_breakin: true` is set (with
`detection_enabled: true`). They differ from login alerts in one point that matters here:
**their messages do show commands that were run on the server**, after a rule has hidden
every word that could be a password. Everything below follows from that.

There are two sides again: what a run reads, and what the installed watcher does on the
server afterwards.

**What a run reads**, on top of what it reads for login alerts. All of it is only
compared, shown, or used to refuse a run. There is **one documented exception, for file
content**: two lists from the watcher go into the report (the status and the learned
list below).

- **auto_sec's own files.** The same shell command as for login alerts also looks at the
  three files of the break-in part (the watcher, its settings, its unit), its folder, its
  boot link and the sender's folder of login markers: absent, a file (SHA-256, and a yes
  or no about the header line), a folder (mode and owner) or a link.
- **The kernel probe**, only with `detection_breakin: true`. The preflight puts a copy of
  the watcher into its scratch folder (`/run/auto-sec/det-sim`, tmpfs, root only, removed
  again) and runs `python3 -I <copy> probe`. The probe asks the kernel for the two kinds
  of notices the watcher needs (it subscribes to process events and sets one fanotify
  mark on the root file system; to see that process events really arrive it starts one
  child process of its own, which ends at once), closes both again and prints one line.
  It reads no settings, writes nothing and leaves nothing behind, so it also runs in
  `--check`. The run reads that line strictly: one JSON object with exactly three
  yes-or-no fields and one short text, or it counts as no answer. A "no" stops the run
  before any change (R08-8). The text is shown after the usual filter.
- **The watcher's status.** When the watcher and its settings are auto_sec's own files,
  the run asks the installed `auto-sec-breakin status --json`. Of the answer it takes
  fixed words (`on`, `dead`, `absent`; `learning`, `armed`), a yes or no, one line of
  text, and up to 20 lines about watched places that changed while no alert was sent.
  The line and those 20 lines are shown in the plan's notes (N08-11) and in the report,
  each after the filter (printable ASCII, braces replaced by `?`, cut to a fixed length).
  After an install the run asks once more, until the answer is `on` (M08-7).
- **What the watcher learned (the exception).** Only when the report is part of the run,
  the preflight asks `auto-sec-breakin learned --json`: unit names and the paths of the
  programs each service started. Up to 40 services with 12 programs each are written
  into the report, after the same filter as the report's `ufw` text (printable ASCII, a
  backtick becomes `'`, braces become `?`), cut, and inside a code block. A unit name or
  a program path can be chosen by whoever can start a program on the server, so this is
  host text in a file. The same holds for the lines about changed places from the
  status, which go into the report in a second code block. The file is for you to read,
  written only on the controller (`reports/`, 0600), never on the server, and auto_sec
  never reads it again.
- The installed program runs as root on the server, and whoever is root there can change
  it. Its answers are treated like any other host data: nothing of them becomes a
  variable value or part of a command, and the lab tests feed the role an
  `auto-sec-breakin` that answers with braces, control characters, wrong types and far
  too much.

**What the run writes on the server** is in the plan before the first file is written.
`/etc/auto-sec/breakin.conf` holds four values from your variables, each checked for its
shape (a number from 1 to 30, two yes-or-no values, unit names that match a strict
pattern). It holds no secret. A fifth line, `test_mode = true`, is written only in
auto_sec's own CI, under the same guard as the fake Telegram address. It lets a test end
the learning time at once, and it shortens the quiet time after the watcher's first
start from 15 minutes to one. `status` says TEST MODE loudly, and so does the plan.

**The watcher** (`/usr/local/sbin/auto-sec-breakin`, run as root by
`auto-sec-breakin-watch.service`).

What it reads:

- **Two kinds of notices from the kernel.** Process events (the process connector, a
  netlink socket): every fork, exec and exit, with process ids. And fanotify
  `FAN_OPEN_EXEC` notices: the file a process opens to run it, with one mark per file
  system. Both are notifications, not permission events: the watcher cannot hold up,
  slow or refuse any program, and when it dies the server runs on as before.
- **`/proc`**, for a process that started a program: its cgroup (this names the
  service), its command line, the path of its program, its parent and its working
  folder. To decide whether a service answers the network: the list of listening TCP
  sockets (`/proc/net/tcp`, `/proc/net/tcp6`), and the program names and open files of
  the processes in that service's own cgroup, only to see whether one of them is a
  known server program or holds such a socket. For a login's greeting
  (the commands `pam_motd` runs at every SSH login, which must not count as "looking
  around"): the environment of that one `run-parts` process, only to see that it holds
  nothing but a `PATH`. No environment is kept or sent.
- **The watched places, once a minute**, through process 1's view of the file system
  (`/proc/1/root`): the `authorized_keys` files (and the key files the SSH server's
  `AuthorizedKeysFile` setting names), the shell start files, `~/.ssh/environment`,
  `~/.pam_environment`, `~/.forward`, `~/.procmailrc` and the own systemd units of root
  and of every account; the SSH server's
  settings; `/etc/passwd`, `/etc/group`, `/etc/shadow`; the sudo, doas and polkit rules;
  cron and at jobs; systemd's unit files, timers and boot links; the files that run at
  every start or login (`/etc/ld.so.preload`, `/etc/profile.d`, `/etc/pam.d` and
  others); the system's hook folders (modprobe, tmpfiles, sysctl, binfmt, xinetd
  and inetd, network hooks, bash completion); and systemd's own settings
  (`system.conf`, `user.conf`, their `.d` folders and the environment generators: 0.10,
  since auto_sec writes a file there itself). The full table is `PLACES` in the
  program. Keys that a program hands out (`AuthorizedKeysCommand`) are not seen;
  `status` says so. Before it touches a path that an
  account can shape, the watcher reads the mount table and stays away from a file
  system an account mounted there (one that never answers would stop it); such a mount
  over a watched place is told once. Of a file it
  keeps the type, size, mode, owner and times and a cut SHA-256 of its first megabyte;
  of a link its target; of a key its type, its SHA256 fingerprint, a short hash of its
  options, and its comment; of an account its name, user id and shell.
- **dpkg's records** (`/var/lib/dpkg/status`, `/var/lib/dpkg/info/*.md5sums`, the lock
  files), only when a watched file under `/etc` or systemd's unit folders changed: a
  file that matches the checksum its package recorded is an update, not an alert.
- **Login sessions** (`/run/systemd/sessions/*`): the process that opened a session, the
  account, the remote host, the terminal. And the **login markers** the sender writes
  for it (next item but one).
- Its own settings, its own folder, the mark of a running auto_sec run
  (`/run/auto-sec/detect-planned`) and the names of the server's top folders.

What it keeps, all of it in `/var/lib/auto-sec/breakin` (0700 root; every file 0600):

- `known.json`: which service started which program, with the time it was first seen.
- `places.json`: what the watched places looked like at the last look (the values
  listed above), and the changes that were not told yet.
- `key`: 32 random bytes, made on this server at the first start.
- `status.json` and `watch.alive`: what `status`, the daily message and the checker read.
- **Passwords: exactly what is kept.** For each account in `/etc/shadow` the watcher
  keeps three things: whether there is a password (none, locked or set), the day the
  file says it was last changed, and a **keyed fingerprint** of the password field. The
  fingerprint is HMAC-SHA256 over the field as it stands in the file (that is the stored
  hash of the password, not the password), keyed with the 32 random bytes of `key`, and
  cut to 12 hex digits. It can answer one question only: "is this field the same as
  last time?". **The field itself is never written to any file of the watcher, never put
  into a message, and never printed by `status` or `learned`.** The lab test searches
  every file and every notice of the watcher for it. Nobody can test password guesses
  against 12 digits of a keyed hash without the key, and the key is readable only by
  root, who can read `/etc/shadow` itself. (`places.json` also holds 8 hex digits that
  name the key, so that a new key does not make every password look changed.)

**The login markers** (`/var/lib/auto-sec/detect/logins/<process id>`, 0700 root, files
0600). With `breakin = true` in its settings the sender writes one small file per SSH or
console login: `q` (a quiet login) or `l` (one that sent an alert), the login's time and
the account's name. The watcher reads them to know which login sessions are yours: a
quiet login sends no "is looking around", and for its first 60 minutes the changes it
makes to watched places are not sent at once (they are told in one message afterwards).
Only root can write there, so only root can make a login look quiet.

**What goes to Telegram** (to your own chat, through the sender; the watcher itself has
no network access at all):

- The name of a service, the path of a program, the command line it was started with
  after the hiding rule, and the name of the program that started it.
- The path of a changed file in a watched place; an account's name, user id and shell;
  a key's type, fingerprint and comment; the account and the remote address of a login.
- Counts and times.
- **Never:** the content of a file, the password field or its fingerprint, an
  environment variable, auto_sec's own token.
- Every value is cut to printable ASCII and a fixed length before it is kept or sent,
  by the watcher and again by the sender. A message has at most 3000 characters and 60
  lines.

**The hiding rule, and its limits.** A command line can hold a secret that someone typed
into it. So a message does not show a command the way it was typed. The rule (`show()`
in the program) works like this:

- **Always hidden:** what follows a switch whose name says "secret" (`--password`,
  `--token`, the `-p` of mysql and the like); the `user:password@` part of an address
  and the values after its `?`; what `echo`, `printf`, `htpasswd` and their like print
  or store; the pattern of `grep`, `sed` and `awk`; code given to `python -c`,
  `perl -e`, `php -r` or `node -e` (a message shows `[code hidden: N characters;
  addresses in it: ...]` in its place); the text of a here-document.
- **Shown:** the program's name; switches; IP addresses; addresses (URLs) of known
  kinds, with the parts of them that look like words or file names; plain file paths in
  the server's real top folders; and, next to a short list of plain system tools only
  (`id`, `ps`, `ls`, `cat`, `chmod`, `kill`, `systemctl`, `useradd`, `apt-get`, `tar`
  and some more), loose names and short numbers.
- **Everything else is hidden as `***`.** Next to every other program (mysql, docker,
  npm, curl, a program auto_sec does not know) a loose word is hidden, whatever it is.
- A long command is shown with its beginning and its end.

The limits:

- A secret **is shown** when it is a loose word and: looks exactly like a plain file
  path in a real folder; looks exactly like an IP address, also with a login name in
  front (`bob@10.20.30.40`); looks like a host name with a known ending; looks like an
  internet address whose parts look like words; looks like a switch; stands next to one
  of the plain system tools (`cat hunter2`); is the value of a switch that is known as
  harmless and looks like a name (`ssh -p WORD`, `docker run --name WORD`,
  `curl --proxy WORD`); is the first loose word behind a program with sub-commands, or
  stands where a program's name stands (`vault hunter2`, `python3 -m hunter2`); or is
  written as `$NAME` in shell text outside single quotes (it is shown as the variable
  the shell reads).
- auto_sec reads a command the way it expects the program to read it. A program it
  reads wrongly can show more than it should. So the rule hides whatever it is not sure
  of, and the price is that harmless words are hidden too.
- The rule has a test of its own (`tests/detection/semantics/test_show.py`): 769
  commands with secrets of 164 shapes (125,347 tries, none shown outside the limits
  above), and 7,136 made-up passwords in 24 places (171,241 tries, nothing shown, whole
  or in pieces). An independent reviewer broke the first version of the rule. It was
  built again and tried again in two rounds; what those found is fixed and in the
  tests. A kind of command that is in none of them can still show a secret.
- With `detection_breakin_commands: false` no command line is put into a message, only
  the program's path.
- A secret that a message showed is in your Telegram chat. Change it.

**The kernel's audit messages (0.10: what a web app's cage reports).** The watcher also
listens to the kernel's audit messages (a netlink socket, the group "read the log"). It
only receives: it sets no audit rule and asks the kernel for nothing.

- **What it reads.** Only datagrams the kernel itself sent (sender 0: anybody may send to
  such a socket). Of those only two record types: AppArmor's records (1400) and the
  system calls that seccomp refused or wrote down (1326); a record of another type is
  dropped before its text is read. A record is read strictly against a fixed shape, and
  whatever does not fit is ignored. From an AppArmor record it takes the verdict
  (refused, or let through in try-out mode), the list's name, the operation and, by its
  kind, the file's or program's name, the right's name, or the network family and
  address. From a seccomp record it takes the list's name, the call's number and the
  answer code. Values the kernel writes as hex are decoded, then every value is cut to
  printable ASCII and a fixed length, as for every other notice.
- **A new right.** Its unit has `CAP_AUDIT_READ` for this. That right lets the watcher
  read every audit record of the server, also typed keys when `pam_tty_audit` is on. The
  watcher takes only the two types above, and keeps only what is about a cage.
- **Whom a record is counted for: by the name of the list alone** (`auto-sec-cage-<name>`,
  also with a child behind it). Any local account can start a program under a loaded
  list, so it can make reports that are told as the app's, and it can use up the limits
  below. A cage message is a signal, not proof of who did it.
- **The limits of a message.** For each app: at most 8 lines for each verdict (the rest
  is "... and N more kinds"), 40 kinds in one collection (more are only counted), 3
  early messages an hour for kinds it has not told in a day, and 100 kinds kept in
  `cage.json` (the oldest makes room); 20 apps are kept. A flood of made-up reports can
  push a real line out of a message and out of the kept list. The audit log (with
  auditd), or `journalctl -k`, is the full record.
- **Losses.** The watcher notices only what is lost at its own socket (it is too full):
  the next message says so, with a count. What the kernel drops before that (its own
  queue is full, a rate limit) is lost without a word. systemd's setting for refused
  calls (role 12) adds records of every service that has a call filter, not only of the
  caged apps; the watcher drops them, but they pass the same queues.

**The trust boundary.**

- The watcher runs as root, with five capabilities and no other (fanotify marks, the
  process connector, reading every file, reading other processes' `/proc` entries,
  reading the kernel's audit messages for what a web app's cage reports). Its
  unit allows no network address family but netlink and UNIX sockets and no IP traffic,
  mounts the system read-only for it, and lets it write only into `/var/spool/auto-sec`
  and `/var/lib/auto-sec/breakin`.
- Only root can write its folder, the queue and the login markers (all 0700 root). An
  ordinary account, or the account of a web app, cannot forge a notice, change what was
  learned or make a login quiet.
- What such an account **can** shape is what the watcher reads about it: a command line,
  the name of a file it creates, the comment of a key, the name of a program. So every
  such value is cut to printable characters and a fixed length, and no value is ever
  run: the watcher starts no shell, and the only other program it starts is `systemctl
  is-active` with fixed words, for `status`.
- **What an attacker with such an account can do:** make noise, and try to stay under
  the rules. The README lists the ways that stay open ("The limits, said plainly"): no
  new program and no change in a watched place; a place to stay that is not on the
  list; a known program whose content was changed; code that runs inside a shell or
  another interpreter the service already uses; a service that is not seen as a network
  service; getting in during the learning days without a dangerous sign; a shell that
  systemd itself starts as root for a service. A name can be borrowed: a process that
  builds a view of the file system of its own (a user namespace with its own mounts)
  can put its file at the path of a known program, and who can change where a path
  leads between a start and the watcher's look can make a script look like a known
  one. Programs in containers and of a user's own systemd are counted, not judged.
  What is new in the first 10 minutes after a boot comes as a note, not as an alert.
  A file system the watcher cannot look into (mounted by an account over a watched
  place, FUSE, NFS and their like) hides what lies behind it; the mount is told once.
  The command line in a message is what a process says about itself a moment after
  its start: a process can change it, or be gone before it is read.
- Independent reviews found ways around the first version of the watcher and broke the
  first version of the rule that hides passwords. Both were built again and tried
  again before the release. More ways may exist. Break-in alerts make a break-in much
  harder to hide; they do not make it impossible.
- **What root on the server can do:** everything. Stop the watcher, delete what it
  learned, write a quiet marker, change the program. The "watcher stopped" message and
  the checker make that visible only if the attacker does not block them too. Break-in
  alerts are not a defence against root, and where a web app runs as root, a hole in it
  gives root at once.
- Break-in alerts notice a break-in after its first command. They do not prevent one.

### What the buttons read, write and do (role 08, 0.9)

The buttons are off unless `detection_buttons: true` is set (with
`detection_enabled: true`). They differ from everything before them in one point: **a
program of auto_sec now acts on the server.** It ends a login session, stops a service,
turns a key line into a comment and asks fail2ban to block an address. And the wish to do
so arrives from the internet, as a press in Telegram. Everything below follows from that.

**The three pieces, and what each can do.** They are three units with different rights.
They are kept apart on purpose: do not merge them.

| Piece | Runs as | Network | May write | What it decides |
|---|---|---|---|---|
| The sender (`auto-sec-alert.service`, as before) | root, system read-only | yes: it sends the messages | `/var/spool/auto-sec`, `/var/lib/auto-sec/detect` | **What a button does.** It writes one record per button when the alert goes out |
| The listener (`auto-sec-buttons.service`, new) | root without any of root's special rights | yes: it asks Telegram for presses (internet sockets only, no way to a local socket) | `/var/spool/auto-sec/orders`, `/var/lib/auto-sec/detect/listen` and nowhere else | Only **that** a button was pressed, and by whom |
| The acting program (`auto-sec-act.service`, new, started by `auto-sec-act.path` when an order waits) | root | none (`IPAddressDeny=any`) | everything root may write: it edits key files in the homes | Whether to act, after it has checked the order against the sender's record |

- **The sender** writes `/var/lib/auto-sec/detect/actions/<code>.json` (0600 in a 0700
  folder) for each button: the kind (`not_me`, `stop_unit`, `lock_key`) and what it is
  about, from the server's own facts: the account, the process id and the session of a
  login, its address, how it was made, the key's fingerprint, the unit's name. The code is
  16 random bytes. A record counts for 24 hours, and 200 are kept at most. The sender
  also keeps the last SSH and console logins in `logins.json` in its own folder.
- **The listener** is the one program of auto_sec that takes in what people send through
  Telegram. (The sender reads only Telegram's short answer to a message of its own.) Of
  Telegram's answers it takes only presses of buttons. A press counts only when it comes
  from the chat of the alerts and from an account that may press, names a button of the
  form `a:`, `y:` or `n:` plus 32 hex digits, and that button's record is there, not
  older than 24 hours and not used. The second tap ("Yes") must come from the same
  account within a minute. Then it writes an order
  (`/var/spool/auto-sec/orders/o.<id>.ord`): the code, the number and the first name of
  the account that pressed (cleaned, 40 characters), and the time. **Nothing else is in
  an order.** Its unit gives it no capability at all (it cannot read a file that belongs
  to another account and is closed to others, and it cannot look into the processes of
  other accounts or of the system's services), no way to a local socket, a read-only system, an
  empty `/run` of its own (the real one holds what the running system would act on:
  systemd's unit files of the moment, udev's rules; only the name resolver's settings
  show through; with the systemd of Ubuntu 22.04 it is the real `/run`, read-only), a
  list of places that are not there for it (`/etc/shadow`, sudo's rules, the SSH
  server's keys, web certificates, VPN keys, containers, backups, logs, other services'
  secrets, the folders where web apps usually live, and the shared places in `/dev`),
  and 100 MB of memory. Why no local socket: root is root for systemd, D-Bus, Docker or
  a database even without capabilities, and they all take requests over local sockets.
  The listener cannot make a socket that reaches one. No line of its unit runs outside
  these limits: when the listener is stopped, killed or fails, systemd itself starts
  the unit that sends "the watcher was stopped". `/sys` is closed to it, and of `/proc`
  it sees the processes only: the kernel's settings under `/proc/sys` are not in its
  view. (One folder there is the reason, `/proc/sys/fs/binfmt_misc`: whoever may write
  to it can make the server start a program of their choice in place of any other. On
  a server the systemd of Ubuntu 24.04 copies that folder into a unit's own `/proc`,
  read-only, but still tied to the server's own mount. The first run on a real server
  showed it; the test machines have nothing mounted there.) It can read the
  records, to show a button's label, and it cannot change one. It must read
  `/etc/auto-sec/detect.conf`, so it holds the bot's token.
- **The acting program** has no network. It takes three things from an order and nothing
  else: which button, who pressed, when. **What to do it reads from the sender's
  record, never from the order**, and it checks every value of the record again. Before
  it does anything it makes a file `<code>.done`, so an action happens at most once. An
  order that waited longer than 10 minutes is not acted on. It refuses a unit on the
  never-stop list (SSH, the consoles, a VPN, systemd's own units, the network, the
  firewall, the disks, auto_sec's own, your `detection_buttons_never_stop`, and every
  unit that is not a `.service`) and never locks a quiet key or a key in
  `detection_buttons_never_lock`. It starts other programs only as a list of words it
  put together itself: no shell, a clean environment, a time limit, and only from
  `/usr/bin`, `/usr/sbin`, `/bin` and `/sbin`. Those programs are `systemctl` (`is-active`,
  `stop`), `loginctl` (`list-sessions`, `show-session`, `terminate-session`), `sshd -T`
  (to learn where an account's key file is) and `fail2ban-client` (`status sshd`,
  `set sshd banip`, and `unbanip` for an undo). **No text from Telegram, from an event or
  from a record is ever run.** It never sends a signal to a process itself, and it never
  deletes a file of yours. Locking a key turns its line into a comment; no line is
  removed. On the way to a key file no link is followed below the account's home (the
  home's own path is taken as the system names it; a key file that is itself a link to a
  name in the same folder is followed that one step). One key can stand in a file in
  more than one written form (an RSA key with zero bytes in front of its numbers is the
  same key for OpenSSH): every form is locked. It is not shut into folders
  of its own like the other units, because it must edit key files in the homes and talk
  to systemd, logind and fail2ban. What it did, and how to undo it, is kept in
  `/var/lib/auto-sec/act` (0700 root).

**What a run reads**, on top of what it reads for login alerts and break-in alerts. All
of it is only compared, shown, or used to refuse a run. There is **one documented
exception, for file content**: the last lines of the acting program's log go into the
report.

- **auto_sec's own files.** The same shell command as before also looks at the four
  files of the buttons (the acting program and three unit files), their four folders and
  their two boot links: absent, a file (SHA-256, and a yes or no about the header line), a
  folder (mode and owner) or a link.
- **Three more values of the status.** Of `auto-sec-detect status --json` the run also
  takes one of two fixed words about the buttons (`on`, `dead`; anything else counts as
  off), one line of text (shown in the plan's notes and the report after the usual
  filter) and a count of the accounts that may press (a number from 0 to 100000; a value
  that is no number counts as 0). After an install with the buttons on the run asks
  again until the answer is `on`, and once more a moment later (M08-8).
- **fail2ban, one yes or no.** Only with the buttons on and
  `detection_buttons_block: true`, the preflight runs `fail2ban-client status sshd` on
  the server and takes its exit code: is the jail `sshd` active? What fail2ban prints
  (its list of blocked addresses) is thrown away on the server and never comes back. The
  answer only decides whether a note is shown (N08-13).
- **What the buttons did (the exception).** Only when the report is part of the run and
  the acting program's folder is there, the preflight reads the last 10 lines of
  `/var/lib/auto-sec/act/done.log`, 300 characters of each. A line holds a time, the
  first 8 characters of a button's code, the kind, the number of the Telegram account
  that pressed, and the outcome. They are written into the report after the same filter
  as the report's other texts (printable ASCII, a backtick becomes `'`, braces become
  `?`), inside a code block. The outcome can hold a unit's name or a path, which
  somebody on the server may have chosen, so this is host text in a file. The file is
  for you to read, written only on the controller (`reports/`, 0600), never on the
  server, and auto_sec never reads it again.
- **During a removal:** one fixed word from the wait for the acting program (`idle`), or
  one of two fixed lines that begin with `left:`. Anything else is not shown.

**What the run writes on the server** is in the plan before the first file is written.
`/etc/auto-sec/detect.conf` gets five more lines from your variables, each checked for
its shape before any connection: a yes or no, numbers of Telegram accounts (R08-13),
fingerprints (R08-14), unit names that match a strict pattern (R08-15), a yes or no. The
plan names the accounts that may press by their numbers, so that the plan id, and with
it your OK, belongs to exactly these accounts. The report shows only how many there
are. **The run itself never ends a session, stops a service of yours, edits a key file
or blocks an address.** Only the acting program does, and only after a press.

**What goes to Telegram:** the label of a button and its code; a short answer to the one
who pressed (to an account that may not press: that fact, the server's label and that
account's own number, at most once a minute); and the result of a press: the label, what
it was about (the account, the address and the time of a login, a unit's name, a key's
fingerprint), the first name and the number of the account that pressed, and what was
and was not done. Every value is cut to printable ASCII and a fixed length first.

**The trust boundary.**

- **Telegram is trusted for one thing: who pressed.** The listener asks
  `api.telegram.org` over TLS and believes what the answer says about the account and
  the chat of a press. Whoever can answer in Telegram's place, or takes over your
  Telegram account, can press.
- **What a press can do is bounded by the alerts that were sent.** A press can only name
  a button that this server offered in the last 24 hours. It cannot name a target, and it
  carries no text that is used. So somebody with your Telegram account can end the
  logins, lock the keys and stop the services that your alerts of the last day named,
  each once. Among those can be your own login: its key is then locked and its address
  blocked. The quiet keys and the never-stop list are not open to that.
- **Whoever holds the bot's token** (it is in `detect.conf`, 0600 root) can send messages
  in the bot's name and can ask Telegram for the presses in the listener's place, which
  stops the buttons (the checker says so after 10 minutes). They cannot hand the
  listener a press: a press reaches it only in Telegram's answer to its own question.
- **An account on the server that is not root** cannot write an order, a record or the
  acting program's folder (all 0700 root). What it can do is cause an alert: log in, or
  make a service start a command line: one it controls, or a shared one that runs its
  jobs (its cron jobs run inside `cron.service`). The button under that alert is about
  that login or that whole service, and you decide whether to press it. The values in the
  record come from the journal, from systemd and from logind, not from the text of a
  message, and each is checked for its shape.
- **Somebody who took over the listener** (through a flaw in how it reads Telegram's
  answers, say) could write orders for the buttons that are there, and so press them.
  They could not make a button, and not change what one does. They could read what a
  root process without capabilities can read outside the closed places, they could
  connect to the TCP and UDP ports that are open on the server itself (a database that
  trusts every local connection would be open to them; systemd, D-Bus and Docker would
  not, because those listen on local sockets), and they would hold the bot's token.
  They could also disturb root's other programs. For the kernel the listener is still
  root, and one root process may send a signal to another, or lower its limits, without
  any capability. So they could stop the SSH server or the watcher, or make the machine
  restart or switch off: an outage, not a way in. They could also look into, and
  change, another root program that holds no capability, and a service that systemd
  runs in a user namespace of root's (`PrivateUsers=`). The list of closed places is never
  complete. A listener that runs as an account of its own, not as root, would close
  most of this. It is not built yet.
- **What root on the server can do:** everything. Switch the buttons off, change the
  programs, undo a lock. The buttons are no defence against root, and they do nothing
  until you have seen the message and pressed.
- A button ends what is still running. It does not undo what was already done on the
  server. "Not me" ends the login's session (`loginctl terminate-session`): what the
  account started outside that session (a cron or `at` job, a service of its own under
  `user@<number>.service`) is not ended.
- A wrong answer from Telegram can make the listener deaf. It believes the number of the
  last update Telegram names and asks only for later ones: one answer with a number far
  too high, and no real press is ever asked for again, while the listener still looks
  healthy to the checker. Only who can answer in Telegram's place can do that. To get
  it back: stop the listener, remove `/var/lib/auto-sec/detect/listen/state.json`,
  start it.
- The tests never call the real Telegram, and in the lab nothing is really stopped,
  ended or blocked: every tool that acts is a stand-in there.

### What the cage reads, writes and does (role 12, 0.10)

The cage is off unless `cage_enabled: true` is set. It runs a web app as a service of
auto_sec's own, as an account of its own, with systemd's limits and a short list (an
AppArmor profile) of what the app may start and write. Code is in
`roles/12-app-cage`.

**What you name.** `cage_sites` holds one entry per app (20 at most): a name, the app's
folder, the node program, what node starts and its arguments, the folders the app writes,
the files with its secrets, the mode, an account and `active`. These values become parts
of a unit file (`User=`, `ExecStart=`, `ReadWritePaths=`), of the AppArmor list and of
command lines. So before any connection (pre-task 2) each one must match a narrow
pattern: a name of small letters, digits and `-`; full paths of letters, digits, `.`, `_`
and `-` only (no space, no `%`, `$`, `*`, quote or brace); paths inside the app's folder
without `.` or `..`; arguments of letters, digits and `@ + = : . _ / -`. The app's folder
may not be in a home folder, in `/tmp` or in a folder of the system. The app's account
starts with `site-`: never `root`, and never an account that something else uses
(`www-data`). `node_modules`, `.next` and `.next/server` are never writable folders, and
neither is a folder that holds the program node starts. A file with secrets may not lie
in a writable folder. Two apps may not share a name, an account or a folder. The
`tests/site/semantics` cases s25 to s36 show each message.

**What a run reads**, as root, through one read-only shell script per app
(`_cage_read_sh` in the role's defaults; the values go to it as separate arguments):
whether AppArmor is on, `apparmor_parser` is there and `fs.protected_hardlinks` is 1;
systemd's version; the account (number and shell) and its group's name; the kind of each
named path (absent, folder, file, link); who owns node and every folder above it, the
app's folder and the folders above each writable folder; for auto_sec's own files (unit
file, list, helper, setting for refused calls) a SHA-256 and a yes or no about the header
line; where the boot link points; the unit's state from `systemctl show`; in which mode
the kernel holds the list; owner, group, mode and number of names of each secrets file;
the names, groups and modes of `.env*` files in the app's folder that not everybody may
read (8 at most);
counts of what in the app's folder everybody may write or is not root's, with the path
and owner number of one of them. The plan also asks systemd which units have edits it has
not loaded yet (R12-7), and `apparmor_parser -Q -K` reads each new list from a scratch
copy in `/run/auto-sec/cage-sim` (tmpfs, root only, removed again) without loading it.

All of it is **only compared, shown, or used to refuse a run.** It is read line by line
against fixed keys; a name or a path from the server is shown only after a strict
pattern, and the parser's and the app's own words (R12-6, M12-2) only after a filter to
letters, digits and a few signs, cut short; each line of the app's log in M12-2 is marked
`app> `, so that it cannot pass for auto_sec's words. **One documented exception**, in a
removal only: the number of the app's account (digits, above 0) and the name of its group (a
strict pattern), as the server gave them, go back to the same server as arguments. The
number tells `find -uid` and `chown --from` which files are the account's; the group
name is only compared with a secrets file's group before that file goes back to root.

**What a run writes and changes** is in the plan before anything changes, and M12-1
reads the server again right before the change: if anything is not as the plan saw it,
nothing is written.

- the account: a system account without login (`/usr/sbin/nologin`, no home folder),
  only when there is none of that name;
- the list `/etc/apparmor.d/auto-sec-cage-<name>` (loaded with `apparmor_parser -r`),
  the unit file `/etc/systemd/system/auto-sec-cage-<name>.service`, the boot link in
  `multi-user.target.wants` and the helper `/usr/local/sbin/auto-sec-cage-prepare`: all
  root's, nobody else may write them;
- with `cage_log_refused_calls: true`, systemd's setting
  `/etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf`, and that folder (root's,
  0755) only when it is missing (the plan says so; a folder that is there is left as it
  is); then a `daemon-reload`, which also runs when a unit that systemd has loaded
  changed;
- the folders in `writable` and what is in them go to the app's account (`chown -R -h`,
  which follows no link), on every run where the top of such a folder is not the
  account's: at the first set-up, and after a build made the folder again; each file in
  `secrets` stays root's and gets the app's group and mode 0640 (group first, so it is
  never open to more accounts);
- it starts an app that does not run (not with `active: false`). **It never stops or
  restarts an app that runs,** and never kills one. The one stop: an app it has just started that does not stay up
  for ten seconds is stopped again (M12-2), so that it does not go round.
- **Never:** it never deletes or changes an existing account or group (R12-3). A file of
  auto_sec's name that does not carry auto_sec's header line, and a boot link that
  points elsewhere, is never replaced or removed (R12-4). It never changes the app's code.

**What runs as root at every start of a caged app.** Only the helper
(`ExecStartPre=+` in the unit); the app itself runs as its account. The helper gets the
account, the app's folder and the writable folders, all from the unit file, which only
root can write. It trusts that file, the account database and
`/proc/sys/fs/protected_hardlinks`; nothing in the app's folders. For each writable
folder it checks that it lies inside the app's folder as a plain path, and walks from `/`
down to the folder above it: each one must be a real folder of root's that nobody else
can write. The folder itself must not be a link. Then it makes the folder when it is
missing, gives it to the account (`chown -h`, mode 0700), and hands over what root wrote
in there (`chown -R -h --from=0`), only while `fs.protected_hardlinks` is 1. Why a link
cannot lead it out: the app cannot change any folder on the way (they are root's), a link
in the last step is refused, `-h` and `-R` do not follow links, and with
`protected_hardlinks` the app cannot give a file of somebody else a second name in its
folder. Anything else stops the helper, and the app does not start.

**Refusals and checks:**

- R12-1: AppArmor is on, `apparmor_parser` is there, systemd is 249 or newer, and
  `fs.protected_hardlinks` is 1.
- R12-2: the app's folder, node and the program node starts are there as named, no
  links; node and the folders above it are root's.
- R12-3: an existing account is a system account without login and with a group of its
  own name; no group of that name without the account.
- R12-4: the unit file, the list, the boot link and the helper are absent or auto_sec's.
- R12-5: only root can change the app's folder and the folders above it and above each
  writable folder; a writable folder is a real folder or not there yet.
- R12-6: `apparmor_parser` accepts each new list.
- R12-7: a `daemon-reload` would load unit edits of yours that systemd has not loaded.
- R12-8: a secrets file is a plain file of root's with one name.
- R12-9: `-e cage_remove` names apps of `cage_sites` (or `all` with `cage_enabled:
  false`), and the tags select layer 12.
- R12-10: an app that is to be taken out still runs (role 12 never stops it).
- M12-1: the server is as the plan saw it, right before the change.
- M12-2: a started app stays up for ten seconds, or it is stopped again.
- M12-3: after a removal, everything the plan listed is gone and the hand-backs hold.

**systemd's setting for refused calls** (`ManagerEnvironment=SYSTEMD_LOG_SECCOMP=1`)
counts for every service of the server that starts after it, not only for the caged
apps: a call that systemd's call filter refuses is still refused, and now leaves one
audit record (`type=SECCOMP`). A record holds the process's numbers, account and audit
session, its program and name, the call's number, and its AppArmor label (`subj=`, which
for a caged app names its list). No argument of the call, no file content.

**The way back** (`-e cage_remove`): one script on the server (`_cage_rm_sh`) proves
each step right before it: the list is taken out of the kernel only while it is
loaded; what the account owns in a writable folder goes to root only below folders that
only root can change and only in a real folder, with `chown -R -h --from=+<number>`,
which follows no link; only when that worked, its access lists are cleared (`setfacl -R
-P -b -k`, which follows no link; a note when `setfacl` is not installed), nobody but root
may write in it any more (`chmod -R go-w`: GNU chmod does not follow the links it meets
on the way), and the links in it are counted for a note (they stay; the note names the
folder from `cage_sites` and a number, no text from the server); a secrets file goes
back to root (mode 0600 first, then group root) only while it is a plain file of root's
with one name and the account's group, below such folders; the boot link goes only
while it points at auto_sec's unit file; a file goes only while it carries auto_sec's
header; AppArmor's stored copies of the list go only as plain files, not links. What it
did not do it says ("left"), and M12-3 reads the server again; access lists or write
rights that could not be cleared fail M12-3 as well. The account stays. The app is not
started again.

**The messages** about what a cage reports or refuses come from the break-in watcher.
How it reads the kernel's audit messages is in "What break-in alerts read and write"
above.

**The report** (role 10) has one line per caged app. Role 12 builds it from the app's
name in `cage_sites` and fixed words chosen by what it read; the only text from the
server in it is a unit name of an earlier cage, after a pattern check.

**The limits, said plainly.**

- Code that runs inside the app can still do what the app does: read the app's own
  secrets, use its database, send mail.
- The network is not limited: the app may open connections to anywhere.
- In try-out mode (`mode: report`) the list refuses nothing; it only reports. Only
  systemd's limits count then.
- The cage does not close the hole in the app. It makes the next step harder.
- A build as root over folders the app can write is outside the cage's protection: the
  app could have put links or a prepared build cache there, and root's build would follow
  the links and trust the cache. The README ("After a new build") says how to build:
  remove the app's writable folders first. auto_sec does not check it.
- Root, the kernel, systemd, AppArmor and node themselves are outside of it. A flaw in
  any of them is a flaw of the cage.
- What the list lets the app read: every file that its account may read by the usual
  rights (`/ r` and `/** r`), apart from what systemd hides from it (the home folders,
  `/etc/auto-sec`, the other processes, the system's `/tmp`). It may map the system's
  libraries (`/usr/lib`, and what AppArmor's base abstraction allows) and its own
  `node_modules`, so it can load native code from there. Its account cannot write in
  either place unless the file rights let it: the plan notes what in the app's folder
  everybody may write or is not root's. It may start
  node again, under the same list, so it can run any JavaScript it can write into its
  own folders: that runs in the same cage. In refuse mode it may write only in its
  writable folders and its own `/tmp`, in files it owns (and the few places of the base
  abstraction, like `/dev/null`).

A new use of host data as an argument, a value or file content needs the same kind of
written exception here, and a review. Treat anything else that crosses this line as a
high-severity bug.

## Supported versions

Pre-1.0: only the latest tag receives fixes. Upgrade before reporting if you can.

| Version | Supported |
|---|---|
| latest tag | ✅ |
| anything older | ❌ |

## Disclosure

Fixes ship in a patch release with the advisory published at the same time, and the
CHANGELOG entry links back to it. If you'd like credit, say so in the report and tell me
how you want to be named.

## Honest limitations

auto_sec is a personal research project and does not promise complete security. Known
gaps — including parts that are shipped but not yet validated end-to-end — are tracked
openly in [docs/RETROSPECTIVE.md](docs/RETROSPECTIVE.md) and the README's Known
limitations. The 0.1–0.5 detectors that did not work as documented are issue #18; 0.6 no
longer installs them. Reading those first may save you a report about something already
known.

The cage for a web app (role 12) is a limit, not a fix. Code that runs inside the app can
still read the app's secrets, use its database and reach the network. In try-out mode
its list refuses nothing. It is tested with one kind of app (Next.js on Node 22, on
Ubuntu 22.04 and 24.04), and an app under pm2 or in Docker is not covered.
