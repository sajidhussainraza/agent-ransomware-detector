# Contributing to Agent Ransomware Detector

Thanks for helping make Agent Ransomware Detector better. This is a
small, dependency-free tool, and contributions that keep it that way
are especially welcome.

## Quick steps

1. Fork the repository and clone your fork.
2. Create a branch for your change:
   `git checkout -b fix/describe-the-change`
3. Make the change. Keep the tool Python standard library only; do not
   add third-party dependencies.
4. Add or update tests in `tests/` for any behaviour you change.
5. Run the full suite and make sure all tests pass:
   `python3 tests/run_tests.py`
6. Run a smoke check of the CLI:
   `python3 agent_ransomware_detector.py --trace examples/sample-attack.jsonl`
7. Open a pull request describing the change and why it helps. Fill in
   the pull request template.

## What to work on

- A new detection rule, with a severity, tests, and a README entry in
  the rules table. Do not add a rule you have not verified against a
  real agent trace: a loose pattern turns ordinary agent work into
  false alarms, and a triage queue built on false alarms gets ignored.
- A corrected pattern for a rule that misses or over-fires, with the
  trace excerpt that shows it (redacted, with synthetic examples).
- Better plain-language wording for a finding or its next step.
- Documentation fixes, typo corrections, and clearer examples.
- Bug reports: include the command you ran, the report excerpt
  involved (use the synthetic samples, never a live trace from a
  production agent), and the output you got versus what you expected.

## Ground rules

- Only audit traces you are authorised to handle. This tool is for
  reviewing your own agents' tool-call traces, not for harvesting
  other people's agent data. A trace can name internal paths,
  hostnames and file contents: treat it as sensitive data.
- Never include a live production trace in an issue or a pull
  request. Use synthetic examples (invented paths, the sample files'
  fixtures) in examples, as the sample files do.
- Keep the tool dependency-free (Python standard library only).
- Do not claim MITRE techniques that do not apply. The techniques
  in the rules table are the real ATT&CK IDs for the behaviour
  each rule catches (T1083, T1005, T1074, T1486, T1048, T1490,
  T1070, T1562, T1053, T1547, T1140, T1059, T1105, T1485,
  T1552, T1027).
