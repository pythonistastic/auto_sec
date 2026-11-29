#!/usr/bin/python3 -I
"""holed_webapp.py - A WEB APP WITH A HOLE, ON PURPOSE. FOR A TEST ONLY.

    NEVER RUN THIS ON A REAL MACHINE.
    Whoever can reach its port can run any command, as the account this
    program runs as.

It belongs to auto_sec's own live test of the break-in alerts
(tests/detection/live/breakin.sh). It stands for a real web app that an
intruder can make run commands (remote code execution), so that the test
can see whether the watcher (auto-sec-breakin) notices what such an app
starts.

What keeps it from doing harm:
  - It starts only on a GitHub-hosted runner, a machine that is thrown
    away after the job: GITHUB_ACTIONS must be "true" and
    RUNNER_ENVIRONMENT must be "github-hosted". Anywhere else it says why
    and ends with exit code 2. Nothing is started then.
  - It listens on 127.0.0.1 only. The address is fixed in this file.
  - The test starts it and the runner is deleted after the job.

Requests:
  GET /run?c=<command>   runs the command through /bin/sh, the way such a
                         hole does, and returns what the command printed
  GET /exec?a=<word>&a=<word>...
                         starts the first word as a program, with the
                         other words as its arguments and without a shell
                         (the way a hole does that hands words to a
                         program), and returns what it printed
  GET /slow              answers "ok" after 2 seconds (a download that
                         takes a moment)
  GET anything else      answers "ok" at once

Usage: holed_webapp.py PORT        (1024 to 65535)
Python standard library only. Runs on Python 3.10 and newer.
"""
import http.server
import os
import subprocess
import sys
import time
import urllib.parse

ADDRESS = "127.0.0.1"          # fixed: this program never listens on another address
NEEDS = (("GITHUB_ACTIONS", "true"), ("RUNNER_ENVIRONMENT", "github-hosted"))
RUN_TIMEOUT = 20               # seconds one command may take
SLOW = 2                       # seconds /slow waits before it answers


def refusal():
    """Why this program must not start here. "" on a GitHub-hosted runner."""
    wrong = ["%s is not \"%s\"" % (name, want) for name, want in NEEDS if os.environ.get(name) != want]
    return ", ".join(wrong)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass                   # no line per request: a command can hold anything

    def do_GET(self):  # noqa: N802 - the name http.server asks for
        url = urllib.parse.urlparse(self.path)
        asked = urllib.parse.parse_qs(url.query)
        cmd = asked.get("c", [""])[0]
        words = asked.get("a", [])
        body = b"ok\n"
        try:
            if url.path == "/run" and cmd:
                # THE HOLE: whatever the request says is run by a shell.
                done = subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL, capture_output=True,
                                      timeout=RUN_TIMEOUT, check=False)
                body = done.stdout + done.stderr
            elif url.path == "/exec" and words:
                # THE SAME HOLE WITHOUT A SHELL: the words of the request are started as a program.
                done = subprocess.run(words, stdin=subprocess.DEVNULL, capture_output=True,
                                      timeout=RUN_TIMEOUT, check=False)
                body = done.stdout + done.stderr
            elif url.path == "/slow":
                time.sleep(SLOW)
        except subprocess.TimeoutExpired:
            body = b"timeout\n"
        except (OSError, ValueError) as exc:
            body = ("cannot start it: %s\n" % type(exc).__name__).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(argv):
    why = refusal()
    if why:
        print("holed_webapp.py: REFUSED. This is a web app with a hole on purpose. It belongs to auto_sec's own "
              "test and starts only on a GitHub-hosted runner (%s). Nothing was started." % why, file=sys.stderr)
        return 2
    if len(argv) != 1 or not argv[0].isdigit() or not 1024 <= int(argv[0]) <= 65535:
        print("usage: holed_webapp.py PORT   (1024 to 65535)", file=sys.stderr)
        return 2
    server = http.server.ThreadingHTTPServer((ADDRESS, int(argv[0])), Handler)
    print("holed_webapp.py: A WEB APP WITH A HOLE ON PURPOSE now listens on %s:%s (auto_sec's live test, on a "
          "GitHub-hosted runner). Every request to /run or /exec runs a command as user id %d."
          % (ADDRESS, argv[0], os.getuid()), file=sys.stderr, flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
