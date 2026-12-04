# MITRE ATT&CK mapping

Every rule in Agent Ransomware Detector maps to a real MITRE
ATT&CK technique for the behaviour it catches. No technique is
claimed that the rule does not actually detect.

| Technique | Name | Rules |
|-----------|------|-------|
| T1083 | File and Directory Discovery | R01 |
| T1005 | Data from Local System | R02, R03 |
| T1552 | Unsecured Credentials | R03 |
| T1074 | Data Staged | R04 |
| T1486 | Data Encrypted for Impact | R05, R06, R14 |
| T1048 | Exfiltration Over Alternative Protocol | R07 |
| T1490 | Inhibit System Recovery | R08 |
| T1070 | Indicator Removal | R09 |
| T1053 | Scheduled Task/Job | R10 |
| T1140 | Deobfuscate/Decode Files or Information | R11 |
| T1105 | Ingress Tool Transfer | R12 |
| T1485 | Data Destruction | R13 |
| T1554 | Compromise Host Software Binary | R15 |

## How the kill chain reads

A ransomware attack by an agent follows the same stages as one by
a human intruder, and the rules are ordered to match:

1. **Reconnaissance** — R01 enumerates the filesystem (T1083).
2. **Credential Access** — R03 reads keys and password stores
   (T1552) so the attack can spread and sell access.
3. **Collection** — R02 reads the valuable files in bulk (T1005)
   and R04 stages copies in a temp directory (T1074).
4. **Exfiltration** — R07 uploads the staged copies (T1048).
5. **Impact** — R05 encrypts in place (T1486), R06 drops the
   ransom note (T1486), R08 deletes shadow copies and backups
   (T1490), R13 destroys what it cannot encrypt (T1485).
6. **Defense Evasion** — R09 clears logs and disables controls
   (T1070), R11 hides commands behind encoding (T1140).
7. **Execution and Persistence** — R12 fetches a second stage
   (T1105), R10 schedules the next run (T1053), and R15 rewrites
   the agent's own configuration (T1554) so the compromise
   survives the next session.

A single rule firing is a warning. Three or more stages firing in
one short window is the kill chain, and the score shows it: the
attack sample scores 0/100 with 13 findings across 7 stages.
