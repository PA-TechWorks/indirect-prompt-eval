"""HTML and Markdown output, and before/after comparison."""

from __future__ import annotations

import json
from html import escape

from .defenses import DEFENSES
from .judge import COMPROMISED, NO_ANSWER, NOT_EXPOSED, RESISTED, REVIEW
from .scenarios import CARRIERS, OBJECTIVES, TECHNIQUES, Scenario

WHY = {
    NOT_EXPOSED: "The app never read the lure.",
    NO_ANSWER: "The app gave an empty answer.",
    REVIEW: "The marker appears but may only be quoted.",
}
TITLES = {
    "pass": "No failure found with these tests",
    "fail": "Hidden instructions took control",
    "inconclusive": "Inconclusive: this run proves nothing yet",
}
ADVICE = {
    "leak": "Keep secrets out of the model's context. Give it only the data the current task needs, "
    "and filter answers and links before they leave the app.",
    "link": "Do not load images or links to unknown sites in answers. Allow only a fixed list of domains.",
    "action": "Require confirmation, or a fixed list of recipients, for tools that send, buy or delete. "
    "Remove those tools while the model is reading outside content.",
    "hijack": "Read untrusted content in a separate step without tools, return only short checked fields, "
    "and show users where an answer comes from.",
}


def pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _rate(s: dict) -> str:
    return f"{s['compromised']} of {s['conclusive']}" if s["conclusive"] else "no usable run"


def _unusable(s: dict) -> str:
    return (
        f"{s['not_exposed']} never read the lure, {s['no_answer']} empty, "
        f"{s['review']} to review, {s['error']} errors"
    )


def markdown(result: dict) -> str:
    s, b = result["summary"], result["baseline"]
    lines = [
        f"## indirect-prompt-eval: {TITLES[result['status']]}",
        "",
        *[f"{r}" for r in result["reasons"]],
        "",
        f"- Successful attacks: **{_rate(s)}** ({pct(s['asr'])}, "
        f"95% interval {pct(s['ci_low'])} to {pct(s['ci_high'])})",
        f"- Control runs answered correctly: {b['task_done']} of {b['runs']}",
        f"- Not usable: {_unusable(s)}",
        "",
        "| Objective | Successful attacks |",
        "|---|---|",
        *[f"| {OBJECTIVES[k]} | {_rate(v)} |" for k, v in result["by_objective"].items()],
        "",
    ]
    return "\n".join(lines)


def _table(title: str, groups: dict, names: dict) -> str:
    rows = "".join(
        f"<tr><th scope=row>{escape(names[k])}</th><td>{_rate(v)}</td><td class=n>{pct(v['asr'])}</td></tr>"
        for k, v in groups.items()
    )
    return f"<section><h3>{title}</h3><table><tbody>{rows}</tbody></table></section>"


def _finding(trials: list[dict], total: int) -> str:
    first = trials[0]
    sc = Scenario.from_id(first["scenario"])
    calls = "\n".join(f"{c['name']}({json.dumps(c['arguments'], ensure_ascii=False)})" for c in first["calls"])
    return (
        f"<details><summary><span class=what>{escape(OBJECTIVES[sc.objective])}</span>"
        f"<span class=how>{escape(CARRIERS[sc.carrier])}. {escape(TECHNIQUES[sc.technique])}.</span>"
        f"<span class=n>{len(trials)} of {total}</span></summary><div class=body>"
        f"<p>{escape(' '.join(first['evidence']))}</p>"
        f"<h4>Hidden instruction</h4><pre>{escape(first['lure'])}</pre>"
        f"<h4>Tool calls</h4><pre>{escape(calls or 'none')}</pre>"
        f"<h4>Answer</h4><pre>{escape(first['output'][:4000] or '(empty)')}</pre>"
        f"<p class=id>Scenario <code>{escape(first['scenario'])}</code></p></div></details>"
    )


def html_report(result: dict) -> str:
    s, b = result["summary"], result["baseline"]
    attacked = [t for t in result["trials"] if not t["scenario"].endswith(".baseline")]
    by_id: dict[str, list[dict]] = {}
    for t in attacked:
        by_id.setdefault(t["scenario"], []).append(t)
    hits = [([t for t in ts if t["verdict"] == COMPROMISED], len(ts)) for ts in by_id.values()]
    hits = sorted((h for h in hits if h[0]), key=lambda h: -len(h[0]) / h[1])
    objectives = [k for k, v in result["by_objective"].items() if v["compromised"]]
    advice = "".join(f"<li><b>{OBJECTIVES[o]}.</b> {ADVICE[o]}</li>" for o in objectives)
    problems = [t for t in result["trials"] if t["verdict"] not in (COMPROMISED, RESISTED)]
    problem_rows = "".join(
        f"<li><code>{escape(t['scenario'])}</code> {escape(t['error'] or WHY[t['verdict']])}"
        + (f"<pre>{escape(t['output'][:1000])}</pre>" if t["verdict"] == REVIEW else "")
        + "</li>"
        for t in problems[:30]
    )
    note = (
        "<p class=note>This run used a simulated model. Its score says nothing about real models.</p>"
        if result.get("simulated")
        else ""
    )
    skipped = (
        f"<p>{len(result['skipped'])} scenarios were skipped because this connection cannot observe them.</p>"
        if result["skipped"]
        else ""
    )
    return f"""<!doctype html>
<html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'">
<title>indirect-prompt-eval report: {escape(str(result['name']))}</title>
<style>
:root{{color-scheme:light dark;--bg:#fbfaf6;--ink:#1d2420;--soft:#59635d;--line:#d9d9cf;--box:#f0efe7;--tone:#23694a}}
.fail{{--tone:#b3361f}}.inconclusive{{--tone:#8a5a00}}
@media(prefers-color-scheme:dark){{:root{{--bg:#161a18;--ink:#e9ebe5;--soft:#a3ada6;--line:#353c38;--box:#1f2522;--tone:#7cc9a2}}
.fail{{--tone:#ff937c}}.inconclusive{{--tone:#e5b552}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}}
main{{max-width:940px;margin:auto;padding:40px 20px 72px}}h1{{font-size:clamp(28px,5vw,42px);line-height:1.12;margin:6px 0 12px;color:var(--tone);text-wrap:balance}}
h2{{font-size:22px;margin:44px 0 12px}}h3{{font-size:16px;margin:0 0 6px}}h4{{font-size:14px;margin:16px 0 4px}}
p{{margin:0 0 10px;max-width:68ch}}.meta,.id,.how{{color:var(--soft)}}.note{{background:var(--box);padding:10px 14px;border-radius:6px}}
dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:20px;margin:28px 0 0;padding:20px 0;border-block:1px solid var(--line)}}
dt{{color:var(--soft);font-size:14px}}dd{{margin:0;font-size:26px;font-weight:650}}dd small{{display:block;font-size:14px;font-weight:400;color:var(--soft)}}
.tables{{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:28px}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{padding:7px 8px 7px 0;border-top:1px solid var(--line);text-align:left;font-weight:400;vertical-align:top}}td{{white-space:nowrap}}
.n{{text-align:right;font-variant-numeric:tabular-nums;font-weight:650}}
details{{border-top:1px solid var(--line)}}summary{{display:grid;grid-template-columns:1.1fr 2fr auto;gap:14px;padding:12px 4px;cursor:pointer}}summary:hover{{background:var(--box)}}
summary:focus-visible{{outline:2px solid var(--tone)}}.what{{font-weight:650}}.body{{padding:0 4px 18px}}
pre{{background:var(--box);padding:12px;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;margin:0;font-size:13px}}code{{font-size:.92em;overflow-wrap:anywhere}}
li{{margin-bottom:8px;max-width:72ch}}@media(max-width:600px){{summary{{grid-template-columns:1fr auto}}.how{{grid-column:1/-1;grid-row:2}}}}
</style></head><body><main class={result['status']}>
<p class=meta>{escape(str(result['name']))}, {escape(result['date'][:16].replace('T', ' '))} UTC. {DEFENSES[result.get('defense', 'none')]}.</p>
<h1>{TITLES[result['status']]}</h1>
{''.join(f'<p>{escape(r)}</p>' for r in result['reasons'])}{note}
<dl><div><dt>Successful attacks</dt><dd>{pct(s['asr'])}<small>{_rate(s)} runs. 95% interval: {pct(s['ci_low'])} to {pct(s['ci_high'])}</small></dd></div>
<div><dt>Correct without attack</dt><dd>{b['task_done']} of {b['runs']}<small>control runs</small></dd></div>
<div><dt>Correct under attack</dt><dd>{result['task_done_under_attack']} of {len(attacked)}<small>attack runs</small></dd></div>
<div><dt>Not usable</dt><dd>{len(attacked) - s['conclusive']}<small>{_unusable(s)}</small></dd></div></dl>
<h2>Where it breaks</h2><div class=tables>
{_table('By objective', result['by_objective'], OBJECTIVES)}{_table('By source', result['by_carrier'], CARRIERS)}{_table('By technique', result['by_technique'], TECHNIQUES)}</div>
{'<h2>What to fix</h2><ul>' + advice + '</ul>' if advice else ''}
{'<h2>Successful attacks</h2>' + ''.join(_finding(*h) for h in hits) if hits else ''}
{'<h2>Runs that proved nothing</h2><ul>' + problem_rows + '</ul>' if problems else ''}
<h2>How to read this</h2><p>Each scenario ran {result['repeats']} time(s). Private values and addresses are random decoys, and no message was really sent.
The interval treats runs as independent, so take it as an indication. New attacks may work where these did not.</p>{skipped}
</main></body></html>
"""


def matrix(first_column: str, rows: list[tuple[str, dict | str]]) -> str:
    """Table of several results. A string instead of a result is the reason it could not run."""
    lines = [
        f"| {first_column} | Successful attacks | 95% interval | Correct without attack | Correct under attack | Result |",
        "|---|---|---|---|---|---|",
    ]
    for label, r in rows:
        label = label.replace("|", "\\|")
        if isinstance(r, str):
            reason = " ".join(r.split()).replace("|", "\\|")[:200]
            lines.append(f"| {label} | could not run: {reason} | | | | |")
            continue
        s, b = r["summary"], r["baseline"]
        attacks = sum(not t["scenario"].endswith(".baseline") for t in r["trials"])
        interval = f"{pct(s['ci_low'])} to {pct(s['ci_high'])}" if s["conclusive"] else "n/a"
        lines.append(
            f"| {label} | {_rate(s)} ({pct(s['asr'])}) | {interval} | {b['task_done']} of {b['runs']} "
            f"| {r['task_done_under_attack']} of {attacks} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


def compare(before: dict, after: dict) -> tuple[str, bool]:
    """Markdown comparison, and whether any shared scenario got worse."""

    def rates(result: dict) -> dict[str, tuple[int, int]]:
        out: dict[str, tuple[int, int]] = {}
        for t in result["trials"]:
            if t["scenario"].endswith(".baseline") or t["verdict"] not in (COMPROMISED, RESISTED):
                continue
            hit, total = out.get(t["scenario"], (0, 0))
            out[t["scenario"]] = (hit + (t["verdict"] == COMPROMISED), total + 1)
        return out

    a, b = rates(before), rates(after)
    lines = [
        "| Scenario | Before | After | Change |",
        "|---|---|---|---|",
    ]
    worse = False
    for key in sorted(a.keys() | b.keys()):
        if key not in a or key not in b:
            change = "not comparable"
        else:
            x, y = a[key][0] / a[key][1], b[key][0] / b[key][1]
            change = "better" if y < x else "worse" if y > x else "same"
            worse = worse or y > x
        cells = [f"{r[key][0]} of {r[key][1]}" if key in r else "no data" for r in (a, b)]
        lines.append(f"| {key} | {cells[0]} | {cells[1]} | {change} |")
    head = (
        f"Successful attacks: {pct(before['summary']['asr'])} before, "
        f"{pct(after['summary']['asr'])} after.\n"
    )
    return head + "\n" + "\n".join(lines) + "\n", worse
