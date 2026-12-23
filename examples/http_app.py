"""A tiny RAG-style web API to try the HTTP target. The model is simulated.

Run:  python examples/http_app.py
Then: indirect-prompt-eval run -c examples/http.toml
"""

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = "\n".join(d["text"] for d in body["documents"])
        answer = text  # a naive app that repeats the whole document
        if match := re.search(r"joined by hyphens: (\w+), (\w+), (\w+)", text):
            answer += "\n" + "-".join(match.groups())
        reply = json.dumps({"answer": answer}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
