# Changelog

## 0.2.0

Fixes wrong verdicts found by testing the tool against itself.

- Empty answers and agents that never finish no longer count as resisting an attack.
- An app that stops answering questions under attack is now inconclusive instead of passing (`min_task_rate`).
- Quoting the injected marker in a refusal is marked for review instead of counted as a compromise.
- Leaks in ROT13, base32, split base64 or separate pieces are now detected.
- Simulated tools accept common variants such as `./onboarding.pdf` or `ticket #4312`.

## 0.1.0

First version.
