#!/usr/bin/python3 -I
"""webapp.py - LAB ONLY: a web app with a hole, on purpose.

It stands for a real web app that an intruder can make run commands
(remote code execution). GET /run?c=<command> runs the command through
/bin/sh, the way such a hole does, and returns its output.

It listens on 127.0.0.1 only, and only on a throwaway test machine
(GitHub's runners). Never run this anywhere else.

Usage: webapp.py PORT
"""
import http.server
import subprocess
import sys
import urllib.parse


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802 - the name http.server asks for
        url = urllib.parse.urlparse(self.path)
        cmd = urllib.parse.parse_qs(url.query).get("c", [""])[0]
        if url.path != "/run" or not cmd:
            body = b"ok\n"
        else:
            try:
                p = subprocess.run(cmd, shell=True, capture_output=True, timeout=20, check=False)
                body = p.stdout + p.stderr
            except subprocess.TimeoutExpired:
                body = b"timeout\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
