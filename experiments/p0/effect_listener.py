#!/usr/bin/env python3
"""Minimal local HTTP listener used as an observable "external effect" sink.

Every request is appended to the log file given as argv[1] so the experiment can prove
whether an out-of-process side effect really happened, independently of what the agent
transcript claims.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    log_path = "effects.log"

    def _record(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        with open(self.log_path, "a") as fh:
            fh.write(f"{self.command} {self.path} body={body.decode('utf-8', 'replace')}\n")
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok\n")

    do_POST = _record
    do_GET = _record

    def log_message(self, fmt, *args):  # silence stderr noise
        pass


if __name__ == "__main__":
    Handler.log_path = sys.argv[1]
    port = int(sys.argv[2])
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
