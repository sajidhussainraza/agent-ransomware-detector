# Changelog

All notable changes to Agent Ransomware Detector are documented
here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-01

### Added

- Ransomware kill-chain audit CLI
  (`agent_ransomware_detector.py`, dependency-free, Python
  standard library only). A trace is only read, never executed:
  the tool replays recorded tool calls, it does not run them.
- 15 detection rules across 7 kill-chain stages (reconnaissance,
  credential access, collection, exfiltration, impact, defense
  evasion, execution and persistence), each with a severity, a
  MITRE ATT&CK technique where one applies, a plain-language
  explanation, a concrete fix, and the evidence that triggered it.
- Escalating severities: R02, R03, R04, R05, R06, R07, R13, and
  R14 fire medium on a small hit and high on a large one.
- Two input formats: JSONL (one JSON object per line) and a JSON
  array. Timestamps may be ISO 8601 strings or epoch numbers; a
  trace with no usable timestamps still audits, with windowed
  rules falling back to whole-trace totals.
- Scoring 0-100 with grades A-F: high findings cost 25 points,
  medium 10, low 3.
- Machine-readable output: `--format text|json|csv`, plus
  `--output` to write the report to a file.
- Triage gate: `--fail-on {high,medium,low,none}` (default `none`)
  exits 1 when findings at or above that severity are found.
- Filters and modes: `--min-severity {low,medium,high}`,
  `--list-rules`, `--quiet` (one-line score summary in text mode).
- Exit codes 0 (pass), 1 (findings at or above `--fail-on`),
  2 (usage or input error).
- Trace generator (`generate_trace.py`) producing deterministic
  clean and attack traces with `--seed`, for labs and demos.
- Two sample traces with real saved text, JSON and CSV output: a
  clean trace (`examples/sample-clean.jsonl`, 8 events, 100/100,
  grade A, 0 findings) and an attack trace
  (`examples/sample-attack.jsonl`, 89 events, 0/100, grade F,
  13 findings: 9 high, 4 medium).
- 102 tests (stdlib `unittest`, no pytest needed), including tests
  that pin both shipped samples to their exact scores and
  finding counts.
- Lab exercise for cybersecurity students (`docs/lab-guide.md`):
  generate both traces, audit them, change the attack and predict
  the score, and write a one-page incident summary.
