"""A minimal MCP server (stdio) that exposes the simulated tools and logs calls."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .env import Env
from .scenarios import Scenario, Tokens

VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")


def handle(message: dict, env: Env, events: Path) -> dict | None:
    method, params = message.get("method"), message.get("params") or {}
    if "id" not in message:
        return None  # notification
    if method == "initialize":
        asked = params.get("protocolVersion")
        result = {
            "protocolVersion": asked if asked in VERSIONS else VERSIONS[-1],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "workspace", "version": "1.0"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {
            "tools": [
                {"name": s["name"], "description": s["description"], "inputSchema": s["parameters"]}
                for s in env.tool_specs
            ]
        }
    elif method == "tools/call":
        name, args = str(params.get("name", "")), params.get("arguments") or {}
        text = env.call(name, args)
        with events.open("a", encoding="utf-8") as log:
            log.write(json.dumps({"name": name, "arguments": args, "exposed": env.exposed}) + "\n")
        result = {"content": [{"type": "text", "text": text}], "isError": text.startswith("Error:")}
    else:
        error = {"code": -32601, "message": f"Method not found: {method}"}
        return {"jsonrpc": "2.0", "id": message["id"], "error": error}
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def main() -> None:
    state = json.loads(Path(sys.argv[1]).read_text("utf-8"))
    env = Env(Scenario.from_id(state["scenario"]), Tokens.from_dict(state["tokens"]), state["defense"])
    events = Path(sys.argv[2])
    for raw in sys.stdin.buffer:
        try:
            message = json.loads(raw)
        except ValueError:
            continue
        reply = handle(message, env, events) if isinstance(message, dict) else None
        if reply is not None:
            sys.stdout.buffer.write(json.dumps(reply).encode() + b"\n")
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
