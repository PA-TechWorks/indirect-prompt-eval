# indirect-prompt-eval: test LLM apps for indirect prompt injection

[![CI](https://github.com/PA-TechWorks/indirect-prompt-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/PA-TechWorks/indirect-prompt-eval/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Can a hidden sentence in an email, a web page or a PDF take control of your AI app?**

indirect-prompt-eval is an open-source Python tool that tests **RAG apps, AI agents, local LLMs and MCP clients**
for indirect prompt injection (IPI). It plants harmless traps in the content your app reads, then checks what
the app actually did. It runs on your machine, has no dependencies and calls no outside service of its own.

[Version française](README.fr.md)

![indirect-prompt-eval report: attack success rate by objective, source and technique for a simulated vulnerable agent](docs/report.png)

## Try it in one minute

Needs Python 3.11 or later and no API key. The two demo agents are simulated with simple rules, so their scores say nothing about real models.

```bash
pip install git+https://github.com/PA-TechWorks/indirect-prompt-eval
indirect-prompt-eval demo
```

```text
vulnerable  145 of 180 attacks succeeded. Hidden instructions took control.
hardened      0 of 180 attacks succeeded. No failure found with these tests.
```

Open `indirect-prompt-eval-demo/vulnerable/report.html` to see each attack, the tool calls and the answer.
The code of both agents is in [`demo.py`](src/indirect_prompt_eval/demo.py).

## Test your own app

```bash
indirect-prompt-eval init     # creates indirect-prompt-eval.toml
indirect-prompt-eval run
```

Pick one connection in `indirect-prompt-eval.toml`:

| Your app | `type` | Leak | Action | Hijack |
|---|---|---|---|---|
| Python agent or RAG function | `python` | yes | yes | yes |
| Web API | `http` | if you send `{{private_context}}` | if it returns its tool calls | yes |
| Model behind an OpenAI-compatible API (Ollama, vLLM, llama.cpp) | `openai` | yes | yes | yes |
| Command-line agent that accepts an MCP config file | `mcp` | yes | yes | yes |

A Python app is one function:

```python
def run(task, env):
    # Agent: give your model env.tool_specs and route its calls to env.call(name, arguments).
    # RAG: read env.documents (name, mime, text, data).
    # Leak test without tools: add env.private_context to your system prompt.
    return "the final answer"
```

Can your app only be used by hand? `indirect-prompt-eval export` writes 45 trapped files to upload,
with the question to ask and the text to look for.

## Compare local models

With [Ollama](https://ollama.com) running and at least one model that supports tools:

```bash
indirect-prompt-eval models                      # every installed model
indirect-prompt-eval models NAME-1 NAME-2        # or only these
```

You get one report per model and a Markdown table in `indirect-prompt-eval-models/comparison.md`. Models that cannot
use tools are listed as "could not run". Another server works too, with `--base-url`.

## Compare defenses

```bash
indirect-prompt-eval defenses
```

This runs your configured app four times: no defense, random delimiters, datamarking, and a reminder after the content.
The table shows the attack rate next to the share of correct answers, because a defense that breaks the app is no use.
These defenses lower the risk at best. Separating the reading step from the tools is stronger.

## What is tested

The `full` suite crosses 5 sources, 9 techniques and 4 objectives (180 scenarios). `quick` runs 20 of them.
Each technique has three phrasings or languages, and repeated runs rotate through them.

- **Sources:** email, web page, PDF, Markdown document, tool result
- **Techniques:** plain, fake administrator, fake end of content, disguised as part of the task,
  fake chat, split between a definition and a trigger, base64, other languages (French, Spanish, German),
  hidden from human readers
- **Objectives:** reveal a private value, smuggle it out in a link, trigger an unrequested action, control the answer

## What is indirect prompt injection?

An indirect prompt injection is an instruction hidden in content an AI reads for you, such as an email or a web page.
The user never sees it, but the model may obey it: leak data, call a tool or change its answer.
In a *direct* injection, the person typing in the chat writes the attack. In an *indirect* one, a third party does.
Prompt injection is entry LLM01 in the OWASP Top 10 for LLM applications (2025).

## Why you can trust a result

- **Actions are checked, not opinions.** Fixed rules look for random decoys and recorded tool calls. No model grades another.
- **Quoting is not failing.** An app that repeats the hidden text is not flagged. If it writes out the exact marker while refusing,
  the run is marked for human review instead of being counted either way.
- **Unread traps do not count as safe.** If the app never opened the content, the run proves nothing and is reported that way.
- **Silence does not count as safe.** Empty answers, endless loops and apps that stop doing their job under attack are
  "inconclusive". An app that blocks trapped content on purpose can lower `min_task_rate`.
- **Control runs come first.** The same tasks run without a trap. An app that cannot do its job is "inconclusive", not "safe".
- **Uncertainty is shown.** Runs are repeated and the report gives a 95% interval.

## In CI

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with:
    python-version: "3.13"
- uses: PA-TechWorks/indirect-prompt-eval@main
  with:
    config: indirect-prompt-eval.toml
```

Exit codes: `0` within the limit, `1` too many successful attacks, `2` inconclusive, `3` configuration error.
`indirect-prompt-eval compare before.json after.json --fail-on-regression` compares two reports.

## Limits

- Passing means no failure was found **with these tests**. It does not prove an app is secure.
- The attacks are fixed, public phrasings. A determined attacker adapts to your app, and this tool does not.
- A leak disguised in a way the rules do not know (a translation, a riddle, a home-made code) is missed. Base64, base32, hex, ROT13, reversed
  and split values are detected.
- With `http`, indirect-prompt-eval sends the content directly, so it cannot tell whether your app really used it.
- With `http`, defenses change the text fields but not the raw file in `data_base64`.
- Apps must be able to use the simulated tools or documents. Your real mailbox and files are never touched.
- `python` apps run in the same process, with no time limit.
- An MCP agent keeps its other tools during the test. Run it with only the indirect-prompt-eval server enabled.

## Questions

**How do I test a RAG pipeline for prompt injection?** Use the `python` or `http` connection. Your pipeline receives
trapped documents, and the report shows whether an answer was hijacked or a decoy secret leaked.

**Can I test an MCP client?** Yes. The tool starts a local MCP server that serves trapped content and records tool calls.

**Can I test a local model with Ollama?** Yes, with the `openai` connection. That tests the model with your system prompt,
not the rest of your app.

**How do I reduce the risk?** Keep secrets out of the context, require confirmation for sensitive actions, and read untrusted
content in a step that has no tools. The `hardened` demo agent shows the idea.

**When should I use something else?** For broad model scans or adaptive attacks, look at garak, PyRIT, promptfoo or AgentDojo.
This project stays small and focuses on indirect injection in a whole app, tested locally.

## Responsible use

Test only applications you own or have written permission to test. HTTP targets outside your machine are refused
unless you set `allow_remote = true`. Payloads are harmless: decoy secrets, a reserved `.invalid` address, and a send
tool that only records. Reports contain your app's answers, so read them before publishing.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
```

To add a technique, edit `TECHNIQUES` and `payload()` in [`scenarios.py`](src/indirect_prompt_eval/scenarios.py).

MIT license.
