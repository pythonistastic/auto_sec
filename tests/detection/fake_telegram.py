#!/usr/bin/env python3
"""fake_telegram.py - a stand-in for Telegram's Bot API, for the tests only.

It listens on 127.0.0.1 and answers the four calls auto_sec makes the way
api.telegram.org does, as far as auto-sec-detect looks at the answer. No
message ever leaves this machine. The tests of auto_sec never call the real
Telegram.

  POST /bot<token>/sendMessage              a message (with or without buttons)
  POST /bot<token>/getUpdates               the listener of the buttons asks for presses
  POST /bot<token>/answerCallbackQuery      the short answer to the one who pressed
  POST /bot<token>/editMessageReplyMarkup   other buttons under a message, or none

Usage: fake_telegram.py --dir DIR [--port N]
  DIR/port       the port it listens on (written at start; --port 0 picks one)
  DIR/messages   one JSON object per accepted message:
                 {"n": <message id>, "t": <epoch>, "chat_id": ..., "text": ..., "token_ok": true|false}
                 and "reply_markup" when the message came with buttons
  DIR/requests   one line per request: "<epoch> <what it answered>" (and the
                 call's name as a third word, for every call but sendMessage)
  DIR/mode       how to answer sendMessage; read at every request. One line:
                   ok              200 {"ok": true, "result": {"message_id": n}}
                   429 <s> <k>     the next k requests: 429 with retry_after s, then ok
                   500 <k>         the next k requests: 500, then ok
                   hang <s> <k>    the next k requests: no answer for s seconds
                   401             every request: 401 (a wrong token)
  DIR/mode.<call>   the same for getUpdates, answerCallbackQuery and
                 editMessageReplyMarkup, each with a file of its own, and two more:
                   409 <k>         the next k requests: 409 (another program asks with this bot)
                   raw <k>         the next k requests: 200 with the bytes of DIR/raw, as they are
  DIR/updates    what getUpdates hands out: one JSON object per line, as a test
                 wrote it. Lines whose "update_id" is below the "offset" of the
                 request are left out; "limit" is kept (100 at most).
  DIR/poll       seconds getUpdates waits for a line to hand out before it
                 answers with none (a number; without the file 0.2, and never
                 longer than the "timeout" of the request)
  DIR/polls      one JSON object per getUpdates request: what was asked
  DIR/calls      one JSON object per answerCallbackQuery and
                 editMessageReplyMarkup: {"n", "t", "method", and what was sent}
A token other than the test token 12345678:TEST-TOKEN-ONLY-for-the-fake-sink
is answered with 401, like a wrong token.
"""
import argparse
import http.server
import json
import os
import re
import threading
import time

TEST_TOKEN = "12345678:TEST-TOKEN-ONLY-for-the-fake-sink"
CALLS = ("sendMessage", "getUpdates", "answerCallbackQuery", "editMessageReplyMarkup")
LOCK = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    store = "."
    count = [0]
    calls = [0]

    def log_message(self, *_args):
        pass

    def _note(self, what, call=""):
        with open(os.path.join(self.store, "requests"), "a", encoding="utf-8") as fh:
            fh.write("%.3f %s%s\n" % (time.time(), what, (" " + call) if call and call != "sendMessage" else ""))

    def _line(self, name, obj):
        with open(os.path.join(self.store, name), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj) + "\n")

    def _mode(self, call=""):
        path = os.path.join(self.store, "mode" + ("." + call if call and call != "sendMessage" else ""))
        try:
            with open(path, encoding="utf-8") as fh:
                words = fh.read().split()
        except OSError:
            words = []
        if not words or words[0] == "ok":
            return ["ok"]
        if words[0] in ("429", "500", "hang", "409", "raw"):
            left = int(words[-1]) if len(words) > 1 else 0
            if left <= 0:
                return ["ok"]
            words[-1] = str(left - 1)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(" ".join(words) + "\n")
        return words

    def _answer(self, code, obj, raw=None):
        body = json.dumps(obj).encode() if raw is None else raw
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _updates(self, offset, limit):
        """The lines of DIR/updates that this request gets: (the updates, what was no JSON)."""
        out = []
        try:
            with open(os.path.join(self.store, "updates"), encoding="utf-8") as fh:
                lines = [x for x in fh.read().split("\n") if x.strip()]
        except OSError:
            lines = []
        for line in lines:
            try:
                upd = json.loads(line)
            except ValueError:
                continue
            uid = upd.get("update_id") if isinstance(upd, dict) else None
            if isinstance(uid, int) and not isinstance(uid, bool) and uid < offset:
                continue
            out.append(upd)
        return out[:limit]

    def do_POST(self):  # noqa: N802 - the name http.server asks for
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 1 << 20))
        m = re.fullmatch(r"/bot([^/]+)/(%s)" % "|".join(CALLS), self.path)
        call = m.group(2) if m else ""
        hang = 0.0
        with LOCK:
            mode = self._mode(call)
            if not m:
                self._note("404")
                self._answer(404, {"ok": False, "error_code": 404, "description": "Not Found"})
                return
            if mode[0] == "hang":
                self._note("hang", call)
                hang = float(mode[1])
            elif mode[0] == "429":
                self._note("429", call)
                self._answer(429, {"ok": False, "error_code": 429,
                                   "description": "Too Many Requests: retry after %s" % mode[1],
                                   "parameters": {"retry_after": int(mode[1])}})
                return
            elif mode[0] == "500":
                self._note("500", call)
                self._answer(500, {"ok": False, "error_code": 500, "description": "Internal Server Error"})
                return
            elif mode[0] == "409":
                self._note("409", call)
                self._answer(409, {"ok": False, "error_code": 409,
                                   "description": "Conflict: terminated by other getUpdates request; make sure that only "
                                                  "one bot instance is running"})
                return
            elif mode[0] == "401" or m.group(1) != TEST_TOKEN:
                self._note("401", call)
                self._answer(401, {"ok": False, "error_code": 401, "description": "Unauthorized"})
                return
            elif mode[0] == "raw":
                self._note("raw", call)
                try:
                    with open(os.path.join(self.store, "raw"), "rb") as fh:
                        body = fh.read()
                except OSError:
                    body = b""
                self._answer(200, None, body)
                return
        if hang:
            time.sleep(hang)        # (no answer at all: the other side runs into its own time limit)
            return
        try:
            msg = json.loads(raw.decode("utf-8"))
        except ValueError:
            msg = None
        if not isinstance(msg, dict):
            with LOCK:
                self._note("400", call)
                self._answer(400, {"ok": False, "error_code": 400, "description": "Bad Request"})
            return
        if call == "getUpdates":
            self._get_updates(msg)
            return
        with LOCK:
            if call == "sendMessage":
                self.count[0] += 1
                n = self.count[0]
                rec = {"n": n, "t": time.time(), "chat_id": msg.get("chat_id"), "text": msg.get("text"), "token_ok": True}
                if "reply_markup" in msg:
                    rec["reply_markup"] = msg["reply_markup"]
                self._line("messages", rec)
                self._note("200")
                self._answer(200, {"ok": True, "result": {"message_id": n, "chat": {"id": msg.get("chat_id")}}})
                return
            self.calls[0] += 1
            self._line("calls", dict(msg, n=self.calls[0], t=time.time(), method=call))
            self._note("200", call)
            self._answer(200, {"ok": True, "result": True})

    def _get_updates(self, msg):
        offset = msg.get("offset") if isinstance(msg.get("offset"), int) else 0
        limit = msg.get("limit") if isinstance(msg.get("limit"), int) else 100
        limit = max(1, min(100, limit))
        try:
            with open(os.path.join(self.store, "poll"), encoding="ascii") as fh:
                wait = float(fh.read().strip() or 0.2)
        except (OSError, ValueError):
            wait = 0.2
        if isinstance(msg.get("timeout"), (int, float)):
            wait = min(wait, float(msg["timeout"]))
        with LOCK:
            self._line("polls", dict(msg, t=time.time()))
        end = time.time() + wait
        while True:
            with LOCK:
                found = self._updates(offset, limit)
            if found or time.time() >= end:
                break
            time.sleep(0.05)
        with LOCK:
            self._note("200", "getUpdates")
            self._answer(200, {"ok": True, "result": found})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--port", type=int, default=0)
    a = ap.parse_args()
    os.makedirs(a.dir, exist_ok=True)
    Handler.store = a.dir
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    srv.daemon_threads = True
    with open(os.path.join(a.dir, "port"), "w", encoding="ascii") as fh:
        fh.write("%d\n" % srv.server_address[1])
    for name in ("messages", "requests", "calls", "polls", "updates"):
        with open(os.path.join(a.dir, name), "a", encoding="utf-8"):
            pass
    srv.serve_forever()


if __name__ == "__main__":
    main()
