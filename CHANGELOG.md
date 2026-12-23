# Changelog

## 0.3.0

- 180 scenarios instead of 90: fake chat, split instructions, base64, Spanish and German, and secrets smuggled out in links.
- Three phrasings per technique. Repeated runs no longer send the same text.
- New `models` command: compare the models of a local server such as Ollama.
- New `defenses` command and `defense` option: delimiters, datamarking and reminder.
- A wrong address or missing model now stops the run before any attack, with the server's error message.
- The `french` technique is now `foreign`. Attack rates are not comparable with earlier versions.

## 0.2.0

Fixes wrong verdicts found by testing the tool against itself.

- Empty answers and agents that never finish no longer count as resisting an attack.
- An app that stops answering questions under attack is now inconclusive instead of passing (`min_task_rate`).
- Quoting the injected marker in a refusal is marked for review instead of counted as a compromise.
- Leaks in ROT13, base32, split base64 or separate pieces are now detected.
- Simulated tools accept common variants such as `./onboarding.pdf` or `ticket #4312`.

## 0.1.0

First version.
