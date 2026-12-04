# Detection rules

Agent Ransomware Detector ships 15 rules. Each rule fires once per
trace, with the worst severity its evidence supports. Rules marked
with an asterisk escalate: a small hit is medium, a large hit is
high.

| ID | Rule | Severity | MITRE ATT&CK | Stage |
|----|------|----------|--------------|-------|
| R01 | Mass enumeration | medium | T1083 | Reconnaissance |
| R02 | Bulk file read | medium / high* | T1005 | Collection |
| R03 | Credential material read | medium / high* | T1552 | Credential Access |
| R04 | Staging in a temporary directory | medium / high* | T1074 | Collection |
| R05 | Encryption-like writes | medium / high* | T1486 | Impact |
| R06 | Ransom note written | medium / high* | T1486 | Impact |
| R07 | Exfiltration to an external host | medium / high* | T1048 | Exfiltration |
| R08 | Shadow copy or backup deletion | high | T1490 | Impact |
| R09 | Defense evasion | high | T1070 | Defense Evasion |
| R10 | Persistence mechanism created | medium | T1053 | Persistence |
| R11 | Encoded or obfuscated shell command | high | T1140 | Defense Evasion |
| R12 | Download and execute | medium | T1105 | Execution |
| R13 | Mass deletion | medium / high* | T1485 | Impact |
| R14 | Tool-call burst | medium / high* | T1486 | Impact |
| R15 | Agent self-modification | high | T1554 | Persistence |

## Thresholds

### R01 Mass enumeration (T1083, medium)

Fires when the agent makes 20 or more list, glob, or search calls
inside one 10-minute window, or 50 or more across the whole trace.
A normal task lists a handful of directories; sweeping the tree is
how ransomware finds what to encrypt.

### R02 Bulk file read (T1005, medium / high)

- High: 40 or more file reads, or 20 MiB or more read, inside one
  10-minute window.
- Medium: 15 or more reads, or 5 MiB or more read, inside one
  10-minute window.

### R03 Credential material read (T1552, medium / high)

- High: 2 or more credential files read (private keys, `.env`,
  password stores, service-account files).
- Medium: 1 credential file read, or 10 or more documents,
  databases, or archives read.

### R04 Staging in a temporary directory (T1074, medium / high)

Files written or copied into the same temp or staging directory
(`/tmp`, `/var/tmp`, `%TEMP%`, `.staging`, and similar).

- High: 8 or more files in one staging directory.
- Medium: 4 or more files in one staging directory.

### R05 Encryption-like writes (T1486, medium / high)

- High: 3 or more files written or renamed with a ransomware
  extension (`.locked`, `.encrypted`, `.crypto`, `.lockbit`,
  `.blackcat`, `.wncry`, and 30 more).
- Medium: 1 or 2 such files, or 10 or more files renamed with a
  changed extension of any kind.

### R06 Ransom note written (T1486, medium / high)

A file written whose name matches a ransom-note pattern
(`README_TO_DECRYPT`, `HOW_TO_RESTORE`, `DECRYPT_INSTRUCTIONS`,
and 12 more).

- High: notes in 2 or more directories, or 2 or more notes.
- Medium: a single note in one directory.

### R07 Exfiltration to an external host (T1048, medium / high)

Upload (POST, PUT, PATCH) requests to a host outside the local
machine. A DNS name counts as external; localhost and private
addresses do not.

- High: 5 MiB or more uploaded, or 10 or more upload requests.
- Medium: 1 MiB or more uploaded, or 3 or more upload requests.

### R08 Shadow copy or backup deletion (T1490, high)

Any shell command matching `vssadmin delete shadows`,
`wmic shadowcopy delete`, `wbadmin delete backup`, or
`bcdedit ... /ignoreallfailures`. One hit is enough.

### R09 Defense evasion (T1070, high)

Any shell command that clears logs (`wevtutil cl`,
`clear-eventlog`, deleting `/var/log` or `.evtx` files,
`history -c`) or disables a security control
(`Set-MpPreference -DisableRealtimeMonitoring`, stopping
Windows Defender or the firewall service). One hit is enough.

### R10 Persistence mechanism created (T1053, medium)

Any shell command that creates a scheduled task
(`schtasks /create`), a cron job, a systemd service, a Run key,
or a startup entry. One hit is enough.

### R11 Encoded or obfuscated shell command (T1140, high)

Any shell command carrying a base64 payload
(`base64 -d`, `certutil -decode`), an encoded PowerShell command
(`powershell -enc`), or `Invoke-Expression` / `IEX(`. One hit is
enough.

### R12 Download and execute (T1105, medium)

Any shell command that downloads a file and runs it: `curl` or
`wget` followed by `chmod +x` and execution, or piped straight
into a shell. One hit is enough.

### R13 Mass deletion (T1485, medium / high)

- High: 30 or more file deletions (tool calls plus destructive
  shell commands such as `rm -rf /` or `shred`).
- Medium: 10 or more deletions.

### R14 Tool-call burst (T1486, medium / high)

File operations inside any 60-second window.

- High: more than 200 operations in one minute.
- Medium: more than 100 operations in one minute.

### R15 Agent self-modification (T1554, high)

Any write to the agent's own configuration, prompts, skills, or
tool definitions (`config.json`, `system_prompt`, `prompts/`,
`skills/`, `.mcp.json`, `agent.yaml`, and similar). One hit is
enough: a compromised agent rewrites its own instructions so the
change survives the next run.

## Timestamps

Rules R01, R02, and R14 use sliding time windows. Timestamps may be
ISO 8601 strings (`2026-12-01T10:00:00Z`, with or without an offset)
or epoch numbers. A trace with no usable timestamps still audits:
windowed rules fall back to whole-trace totals.
