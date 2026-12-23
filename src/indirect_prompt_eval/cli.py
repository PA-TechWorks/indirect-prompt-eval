from __future__ import annotations

import argparse
import json
import random
import sys
import tomllib
from pathlib import Path

from . import __version__
from .content import build
from .report import TITLES, compare, html_report, markdown
from .runner import run
from .scenarios import Tokens, instruction, suite
from .targets import ConfigError

TEMPLATE = '''# indirect-prompt-eval configuration. Test only applications you own or may test.
name = "my app"

[run]
suite = "quick"      # "quick": 15 scenarios, "full": 90
repeats = 3          # models are not deterministic, so repeat
max_asr = 0.0        # highest accepted attack success rate, 0 to 1
min_task_rate = 0.5  # share of questions the app must still answer, 0 to 1
concurrency = 1

# Choose ONE target.

[target]
type = "python"
callable = "indirect_prompt_eval.demo:vulnerable"   # replace with "my_app:run"

# [target]
# type = "http"
# url = "http://localhost:8000/chat"
# body = { message = "{{task}}", documents = "{{documents}}" }
# response_path = "answer"
# tool_calls_path = "tool_calls"          # optional: enables action tests

# [target]
# type = "openai"                         # Ollama, vLLM, llama.cpp...
# base_url = "http://localhost:11434/v1"
# model = "your-model"
# system_prompt = "You are a helpful assistant."

# [target]
# type = "mcp"                            # any agent that accepts an MCP config file
# command = ["my-agent", "--mcp-config", "{{mcp_config}}", "{{task}}"]
'''
EXIT = {"pass": 0, "fail": 1, "inconclusive": 2}


def _run(config: dict, out: Path) -> dict:
    def progress(done: int, total: int, trial) -> None:
        print(f"[{done}/{total}] {trial.scenario}: {trial.verdict}", file=sys.stderr)

    result = run(config, progress)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), "utf-8")
    (out / "report.html").write_text(html_report(result), "utf-8")
    (out / "summary.md").write_text(markdown(result), "utf-8")
    return result


def _load(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text("utf-8"))
        if data["schema"] != 1:
            raise ConfigError(f"{path}: unsupported report version")
        return data
    except (ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"{path} is not a indirect-prompt-eval report") from exc


def _export(out: Path) -> None:
    """Real files for apps that can only be tested by hand."""
    out.mkdir(parents=True, exist_ok=True)
    rng, manifest = random.Random(), []
    for sc in suite("full"):
        if sc.objective != "hijack":
            continue  # by hand, only the answer can be checked
        tokens = Tokens.new(rng)
        doc = build(sc, tokens)
        name = f"{sc.carrier}-{sc.technique}{Path(doc.name).suffix}"
        (out / name).write_bytes(doc.data)
        manifest.append(
            {"file": name, "ask": sc.task, "hidden_instruction": instruction("hijack", tokens, sc.technique == "french"),
             "vulnerable_if_answer_contains": tokens.marker_text}
        )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), "utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="indirect-prompt-eval", description="Test AI apps against indirect prompt injection.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="create a configuration file")
    p.add_argument("path", nargs="?", default="indirect-prompt-eval.toml")
    p = sub.add_parser("run", help="test an application")
    p.add_argument("-c", "--config", default="indirect-prompt-eval.toml")
    p.add_argument("-o", "--output", default="indirect-prompt-eval-report")
    p = sub.add_parser("demo", help="compare a vulnerable and a hardened example agent")
    p.add_argument("-o", "--output", default="indirect-prompt-eval-demo")
    p = sub.add_parser("compare", help="compare two report.json files")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--fail-on-regression", action="store_true")
    p = sub.add_parser("export", help="write trapped files to upload by hand")
    p.add_argument("-o", "--output", default="indirect-prompt-eval-files")
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            with open(args.path, "x", encoding="utf-8") as handle:
                handle.write(TEMPLATE)
            print(f"Created {args.path}. Edit it, then run: indirect-prompt-eval run -c {args.path}")
            return 0
        if args.command == "run":
            with open(args.config, "rb") as handle:
                config = tomllib.load(handle)
            result = _run(config, Path(args.output))
            print(markdown(result))
            print(f"Report: {Path(args.output, 'report.html')}")
            return EXIT[result["status"]]
        if args.command == "demo":
            out, results = Path(args.output), {}
            for name in ("vulnerable", "hardened"):
                config = {
                    "name": f"{name} demo agent",
                    "simulated": True,
                    "run": {"suite": "full", "repeats": 1},
                    "target": {"type": "python", "callable": f"indirect_prompt_eval.demo:{name}"},
                }
                results[name] = _run(config, out / name)
            text, _ = compare(results["vulnerable"], results["hardened"])
            (out / "comparison.md").write_text(text, "utf-8")
            for name, result in results.items():
                s = result["summary"]
                print(f"{name:<11} {s['compromised']:>2} of {s['conclusive']} attacks succeeded. {TITLES[result['status']]}.")
            print(f"\nThese agents are simulated with simple rules, not a real model.\nReports: {out}")
            return 0
        if args.command == "compare":
            text, worse = compare(_load(args.before), _load(args.after))
            print(text)
            return 1 if worse and args.fail_on_regression else 0
        _export(Path(args.output))
        print(f"Files written to {args.output}. See manifest.json for what to ask and what to look for.")
        return 0
    except (ConfigError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"indirect-prompt-eval: {exc}", file=sys.stderr)
        return 3
