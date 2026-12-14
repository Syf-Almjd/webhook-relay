"""Publishes N events at a local sink and times how long delivery takes.

Run the app with RELAY_ALLOW_PRIVATE_TARGETS=true, then: python3 scripts/load.py 2000
"""

import json
import os
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
KEY = os.environ["RELAY_API_KEY"]
seen = set()


class Sink(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        seen.add(self.headers["Webhook-Id"])
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def post(path, body, **headers):
    request = urllib.request.Request(
        "http://127.0.0.1:8080" + path,
        json.dumps(body).encode(),
        {"Authorization": f"Bearer {KEY}", "Content-Type": "application/json", **headers},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


server = Server(("0.0.0.0", 9009), Sink)
threading.Thread(target=server.serve_forever, daemon=True).start()
post("/api/endpoints", {"url": "http://host.docker.internal:9009/sink"})

run = str(time.time())
start = time.time()
with ThreadPoolExecutor(8) as pool:
    list(pool.map(lambda i: post("/api/events", {"n": i}, **{"Idempotency-Key": f"{run}-{i}"}), range(N)))
published = time.time() - start
while len(seen) < N and time.time() - start < 300:
    time.sleep(0.05)
total = time.time() - start
print(f"published {N} in {published:.1f}s ({N / published:.0f}/s)")
print(f"delivered {len(seen)} in {total:.1f}s ({len(seen) / total:.0f}/s)")
