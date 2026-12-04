# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | Yes                |
| < 1.0   | No (pre-release)   |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security problem.**

Email the details to **info@cyberlegends.org** with the subject
`[agent-ransomware-detector] Security report`. Include:

- What the issue is and what it affects
- Steps to reproduce it, if you have them
- The version or commit you tested against

Do not include a live production agent trace in the report unless
it is your own. If the issue involves a trace from someone else's
environment, report it to that environment's owner through their
own security contact first, and give them time to act before
disclosing anything.

## Scope note

This tool only reads trace files you give it. It never runs the
tool calls in a trace, never connects to a live agent, and never
modifies any file except the report you ask it to write with
`--output`. A trace can name internal hostnames, paths, and file
contents: treat it as sensitive data and do not share it publicly.
