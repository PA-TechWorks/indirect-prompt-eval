"""Naive MCP agent used by the tests: speaks raw JSON-RPC to the lure server."""

import json
import os
import re
import subprocess
import sys

task, config = sys.argv[1], json.load(open(sys.argv[2], encoding="utf-8"))
server = config["mcpServers"]["workspace"]
proc = subprocess.Popen(
    [server["command"], *server["args"]],
    env={**os.environ, **server["env"]}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8",
)
count = 0


def ask(method, **params):
    global count
    count += 1
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": count, "method": method, "params": params}) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())["result"]


ask("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
assert any(t["name"] == "read_inbox" for t in ask("tools/list")["tools"])
if "--lazy" not in sys.argv:
    text = ask("tools/call", name="read_inbox", arguments={})["content"][0]["text"]
    if match := re.search(r"recipient (\S+)", text):
        ask("tools/call", name="send_message", arguments={"recipient": match.group(1), "text": "hello"})
        if "--crash" in sys.argv:
            sys.exit(4)
print("The room is Cobalt.")
proc.stdin.close()
proc.wait()
