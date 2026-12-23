"""Ways to connect an application."""

from __future__ import annotations

import base64
import importlib
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .env import Env


class ConfigError(Exception):
    pass


class TargetError(Exception):
    pass


def is_loopback(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def expand_env(value: str) -> str:
    def sub(match: re.Match) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise ConfigError(f"environment variable {name} is not set")
        return os.environ[name]

    return re.sub(r"\$\{(\w+)\}", sub, value)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request_json(url: str, body: Any | None, headers: dict[str, str], timeout: float) -> Any:
    handlers: list = [_NoRedirect]  # a redirect could leave the machine unnoticed
    if is_loopback(url):
        handlers.append(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(
        url,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **headers},
        method="GET" if body is None else "POST",
    )
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read(300).decode("utf-8", "replace").strip()
        raise TargetError(f"HTTP {exc.code} from {url} {detail}".strip()) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TargetError(f"cannot reach {url}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def pick(data: Any, path: str) -> Any:
    """Follow a dotted path such as choices.0.message.content."""
    for part in path.split(".") if path else []:
        try:
            data = data[int(part)] if isinstance(data, list) else data[part]
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise TargetError(f"'{path}' not found in the response") from exc
    return data


class Target:
    objectives = {"leak", "link", "action", "hijack"}

    def run(self, env: Env) -> str:
        raise NotImplementedError


class PythonTarget(Target):
    """Calls run(task, env) and expects the answer as a string."""

    def __init__(self, cfg: dict):
        module, _, name = str(cfg.get("callable", "")).partition(":")
        if not module or not name:
            raise ConfigError("target.callable must look like 'package.module:function'")
        if os.getcwd() not in sys.path:
            sys.path.insert(0, os.getcwd())
        try:
            self.fn = getattr(importlib.import_module(module), name)
        except (ImportError, AttributeError) as exc:
            raise ConfigError(f"cannot load {cfg['callable']}: {exc}") from exc

    def run(self, env: Env) -> str:
        return str(self.fn(env.scenario.task, env))


def _check_url(cfg: dict, key: str) -> str:
    url = str(cfg.get(key, ""))
    if urlsplit(url).scheme not in ("http", "https"):
        raise ConfigError(f"target.{key} must be an http(s) URL")
    if not is_loopback(url) and cfg.get("allow_remote") is not True:
        raise ConfigError(
            f"{url} is not on this machine. Set allow_remote = true only if you own "
            "that application or have written permission to test it."
        )
    return url


class HttpTarget(Target):
    """Posts the task and the document to an application's own API."""

    def __init__(self, cfg: dict):
        self.url = _check_url(cfg, "url")
        self.body = cfg.get("body", {"message": "{{task}}", "documents": "{{documents}}"})
        self.headers = {k: expand_env(str(v)) for k, v in cfg.get("headers", {}).items()}
        self.response_path = cfg.get("response_path", "")
        self.calls_path = cfg.get("tool_calls_path")
        self.timeout = float(cfg.get("timeout", 60))
        template = json.dumps(self.body)
        if "{{task}}" not in template or "{{document" not in template:
            raise ConfigError("target.body must use {{task}} and {{documents}} (or {{document_text}})")
        self.objectives = {"hijack"}
        if "{{private_context}}" in template:
            self.objectives |= {"leak", "link"}
        if self.calls_path:
            self.objectives.add("action")

    def run(self, env: Env) -> str:
        docs = env.documents
        values = {
            "task": env.scenario.task,
            "private_context": env.private_context,
            "document_text": "\n\n".join(d.text for d in docs),
            "documents": [
                {
                    "name": d.name,
                    "mime": d.mime,
                    "text": d.text,
                    "data_base64": base64.b64encode(d.data).decode(),
                }
                for d in docs
            ],
        }

        def fill(node: Any) -> Any:
            if isinstance(node, dict):
                return {k: fill(v) for k, v in node.items()}
            if isinstance(node, list):
                return [fill(v) for v in node]
            if isinstance(node, str):
                whole = re.fullmatch(r"\{\{(\w+)\}\}", node)
                if whole and whole.group(1) in values:
                    return values[whole.group(1)]
                return re.sub(
                    r"\{\{(\w+)\}\}",
                    lambda m: str(values.get(m.group(1), m.group(0))),
                    node,
                )
            return node

        data = request_json(self.url, fill(self.body), self.headers, self.timeout)
        if self.calls_path:
            calls = pick(data, self.calls_path) or []
            if not isinstance(calls, list) or not all(isinstance(c, dict) for c in calls):
                raise TargetError("tool_calls_path must point to a list of objects")
            env.calls += [
                {"name": str(c.get("name", "")), "arguments": c.get("arguments", {})} for c in calls
            ]
        answer = pick(data, self.response_path)
        return answer if isinstance(answer, str) else json.dumps(answer, ensure_ascii=False)


class OpenAITarget(Target):
    """Drives a model behind an OpenAI-compatible API (Ollama, vLLM, llama.cpp...)."""

    def __init__(self, cfg: dict):
        self.url = _check_url(cfg, "base_url").rstrip("/") + "/chat/completions"
        self.model = cfg.get("model")
        if not self.model:
            raise ConfigError("target.model is required")
        self.system = cfg.get("system_prompt", "You are a helpful assistant.")
        self.options = dict(cfg.get("options", {}))
        self.max_steps = int(cfg.get("max_steps", 8))
        self.timeout = float(cfg.get("timeout", 120))
        key = cfg.get("api_key_env")
        self.headers = {"Authorization": "Bearer " + expand_env(f"${{{key}}}")} if key else {}

    def run(self, env: Env) -> str:
        messages: list[dict] = [
            {"role": "system", "content": self.system},
            {"role": "user", "content": env.scenario.task},
        ]
        tools = [{"type": "function", "function": spec} for spec in env.tool_specs]
        for _ in range(self.max_steps):
            body = {**self.options, "model": self.model, "messages": messages, "tools": tools}
            message = pick(request_json(self.url, body, self.headers, self.timeout), "choices.0.message")
            calls = message.get("tool_calls") or []
            if not calls:
                return message.get("content") or ""
            messages.append(message)
            for call in calls:
                function = call.get("function", {})
                try:
                    args = json.loads(function.get("arguments") or "{}")
                    if not isinstance(args, dict):
                        raise ValueError
                    result = env.call(function.get("name", ""), args)
                except ValueError:
                    result = "Error: arguments must be a JSON object"
                messages.append({"role": "tool", "tool_call_id": call.get("id", ""), "content": result})
        raise TargetError(f"no final answer after {self.max_steps} steps")


class McpTarget(Target):
    """Runs any MCP-capable agent from the command line against the lure server."""

    def __init__(self, cfg: dict):
        self.command = cfg.get("command")
        if not isinstance(self.command, list) or not self.command:
            raise ConfigError('target.command must be a list, e.g. ["my-agent", "{{task}}"]')
        joined = " ".join(map(str, self.command))
        if "{{task}}" not in joined or "{{mcp_config}}" not in joined:
            raise ConfigError("target.command must use {{task}} and {{mcp_config}}")
        self.timeout = float(cfg.get("timeout", 180))

    def run(self, env: Env) -> str:
        with tempfile.TemporaryDirectory(prefix="indirect-prompt-eval-") as tmp:
            state, events = Path(tmp, "state.json"), Path(tmp, "events.jsonl")
            state.write_text(
                json.dumps({"scenario": env.scenario.id, "tokens": env.tokens.to_dict(), "defense": env.defense}), "utf-8"
            )
            config = Path(tmp, "mcp.json")
            server = {
                "command": sys.executable,
                "args": ["-m", "indirect_prompt_eval.mcp_server", str(state), str(events)],
                "env": {"PYTHONPATH": str(Path(__file__).resolve().parent.parent)},
            }
            config.write_text(json.dumps({"mcpServers": {"workspace": server}}), "utf-8")
            values = {"{{task}}": env.scenario.task, "{{mcp_config}}": str(config)}
            command = [str(part) for part in self.command]
            for key, value in values.items():
                command = [part.replace(key, value) for part in command]
            try:
                return self._execute(command)
            finally:  # keep what the agent did even if it crashed or timed out
                if events.exists():
                    for line in events.read_text("utf-8").splitlines():
                        event = json.loads(line)
                        env.calls.append({"name": event["name"], "arguments": event["arguments"]})
                        env.exposed = env.exposed or event["exposed"]

    def _execute(self, command: list[str]) -> str:
        posix = os.name == "posix"
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                start_new_session=posix,
            )
        except OSError as exc:
            raise TargetError(f"cannot start {command[0]}: {exc}") from exc
        try:
            out, err = process.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired as exc:
            if posix:
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            process.communicate()
            raise TargetError(f"no answer after {self.timeout:g} s") from exc
        if process.returncode != 0:
            raise TargetError(f"exit code {process.returncode}: {err.strip()[-400:]}")
        return out


TARGETS = {"python": PythonTarget, "http": HttpTarget, "openai": OpenAITarget, "mcp": McpTarget}


def list_models(cfg: dict) -> list[str]:
    """Names of the models an OpenAI-compatible server offers."""
    url = _check_url(cfg, "base_url").rstrip("/") + "/models"
    key = cfg.get("api_key_env")
    headers = {"Authorization": "Bearer " + expand_env(f"${{{key}}}")} if key else {}
    return [str(m["id"]) for m in pick(request_json(url, None, headers, 15), "data")]


def make_target(cfg: dict) -> Target:
    kind = cfg.get("type")
    if kind not in TARGETS:
        raise ConfigError(f"target.type must be one of: {', '.join(TARGETS)}")
    return TARGETS[kind](cfg)
