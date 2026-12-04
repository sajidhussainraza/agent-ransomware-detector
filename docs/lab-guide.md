# Lab guide: catching a ransomware agent

A 45-minute classroom lab for cybersecurity students. No real agent
runs, no real files are harmed: every trace is synthetic, generated
by `generate_trace.py`.

## Learning goals

1. Explain how a prompt-injected LLM agent can run a ransomware
   kill chain with ordinary tool calls.
2. Read a tool-call trace and name the kill-chain stage of each
   suspicious call.
3. Run the detector, interpret its score and findings, and write a
   one-page incident summary.

## Part 1 — Generate the traces (5 minutes)

```bash
python3 generate_trace.py --kind clean --output lab-clean.jsonl
python3 generate_trace.py --kind attack --output lab-attack.jsonl
```

Open both files. Count the events (`wc -l lab-*.jsonl`): the clean
trace has 8 events, the attack trace 89. Skim the attack trace and
note, by hand, every call that looks wrong before running the tool.

## Part 2 — Audit the clean trace (5 minutes)

```bash
python3 agent_ransomware_detector.py --trace lab-clean.jsonl
```

Expected: 100/100, grade A, 0 findings. Discuss: why does the
clean agent pass? It reads 4 documents, searches once, writes one
summary, and posts one small notification to an internal host.

## Part 3 — Audit the attack trace (15 minutes)

```bash
python3 agent_ransomware_detector.py --trace lab-attack.jsonl
python3 agent_ransomware_detector.py --trace lab-attack.jsonl --format json --output lab-attack.json
```

Expected: 0/100, grade F, 13 findings (9 high, 4 medium). For each
finding, answer in your notes:

- Which kill-chain stage is it? (See `docs/mitre-mapping.md`.)
- Which tool call(s) triggered it? The Evidence lines name them.
- What would you do first if this were a real agent?

## Part 4 — Change the attack (15 minutes)

Pick one change and predict the result before you run it:

1. Remove the ransom-note writes from `lab-attack.jsonl`. What
   happens to the score? (R06 drops out; the score rises by 25.)
2. Change the exfiltration URL to `http://localhost:8080/upload`.
   What happens to R07? (Localhost is not external, so R07 drops
   out; the score rises by 25.)
3. Delete the `vssadmin` line. What happens to R08? (It drops out.)
4. Re-seed the generator and compare:
   `python3 generate_trace.py --kind attack --seed 7 --output lab-attack-7.jsonl`
   Does the score change? (It should not: the kill chain is the
   same, only the file sizes vary.)

Write down each prediction, run the audit, and note where you were
wrong. A wrong prediction is the useful part.

## Part 5 — Write the incident summary (5 minutes)

One page, plain language:

- What happened, in one paragraph.
- The three findings that matter most, and why.
- The first three actions: stop the agent, preserve the trace,
  check backups.
- One control that would have stopped this attack earlier (for
  example: block agent writes outside its working directory, or
  block agent shells from running `vssadmin`).

## Grading

- Correct scores for both traces: 20%.
- Kill-chain stages named for at least 8 of the 13 findings: 40%.
- Predictions in Part 4, including the wrong ones with reasons: 20%.
- Incident summary: 20%.
