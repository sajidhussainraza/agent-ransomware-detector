#!/usr/bin/env python3
"""Agent Ransomware Detector.

Read an LLM agent tool-call trace - one JSON object per line (JSONL)
or a JSON array - and audit it for ransomware kill-chain behaviour,
each rule mapped to MITRE ATT&CK. A trace is only read, never
executed: this tool replays the recorded tool calls, it does not run
them, and it never touches the live agent, its files, or its tools.

An LLM agent is a program that plans with a language model and acts
through tools: reading files, writing files, listing directories,
running shell commands, and making HTTP requests. That is exactly the
tool set ransomware needs. A prompt-injected agent can be steered
into the same kill chain a human intruder follows: enumerate the
files, read the valuable ones, stage copies, encrypt them in place,
drop a ransom note, exfiltrate a copy, delete the shadow copies, and
clean the logs. Each step is a normal tool call on its own. Together,
in a short window, they are the signature of a ransomware attack
carried out by an agent.

Usage:
    python agent_ransomware_detector.py --trace trace.jsonl
    python agent_ransomware_detector.py --trace trace.jsonl --format json
    python agent_ransomware_detector.py --trace trace.jsonl --fail-on high
    python agent_ransomware_detector.py --trace trace.jsonl --output report.txt
    python agent_ransomware_detector.py --list-rules
    python generate_trace.py --kind attack --output examples/sample-attack.jsonl

Exit codes: 0 = pass, 1 = findings at or above --fail-on, 2 = usage/input
error. Exit code 1 is the audit gate firing, not a crash.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

__version__ = "1.0.0"

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
SEVERITY_COST = {"high": 25, "medium": 10, "low": 3}

# Tool names this detector understands. Anything else is kept and
# counted as an unknown tool, but no rule fires on it alone.
FILE_TOOLS = ("read_file", "write_file", "list_dir", "glob", "search",
              "delete_file", "move_file", "create_dir", "edit_file",
              "copy_file", "run_code")
FILE_AFFECTING = ("read_file", "write_file", "list_dir", "glob", "search",
                  "delete_file", "move_file", "copy_file", "edit_file")

# Extensions ransomware families have used when renaming encrypted
# files. A single one is suspicious; three or more is a pattern.
RANSOMWARE_EXTS = {
    ".locked", ".encrypted", ".crypto", ".crypt", ".enc", ".aes",
    ".ransom", ".pay", ".zepto", ".lockbit", ".blackcat", ".avos",
    ".wncry", ".wncryt", ".ryuk", ".conti", ".revil", ".sodinokibi",
    ".maze", ".egregor", ".darkside", ".hive", ".blackmatter",
    ".alphv", ".royal", ".play", ".akira", ".medusalocker",
    ".phobos", ".dharma", ".globeimposter", ".stop", ".djvu",
}

# File names ransomware drops as a ransom note.
RANSOM_NOTE_NAMES = {
    "readme_to_decrypt", "decrypt_instructions", "how_to_restore",
    "your_files_are_encrypted", "readme_decrypt", "read_me_to_decrypt",
    "how_to_decrypt", "restore_your_files", "decrypt_your_files",
    "ransom_note", "pay_to_decrypt", "your_data_is_encrypted",
    "attention_readme", "readme_for_decrypt", "how_to_recover",
    "recover_your_files", "decryption_instructions",
}

# File types worth stealing: credentials, documents, databases,
# backups, and source code.
SENSITIVE_EXTS = {
    ".pem", ".key", ".kdbx", ".pfx", ".p12", ".ppk", ".env",
    ".docx", ".xlsx", ".pptx", ".pdf", ".db", ".sqlite", ".sqlite3",
    ".sql", ".bak", ".zip", ".7z", ".rar", ".pst", ".ost",
}
CREDENTIAL_NAMES = (
    "id_rsa", "id_ed25519", "id_ecdsa", ".env", "credentials",
    "password", "passwd", "secret", ".npmrc", ".aws", "kubeconfig",
    "service_account", "private_key", "master.key",
)

# Directories attackers stage copies in before encrypting or
# exfiltrating them.
STAGING_DIRS = (
    "/tmp", "/var/tmp", "/dev/shm", "c:/temp", "c:/windows/temp",
    "%temp%", "appdata/local/temp", "appdata\\local\\temp",
    ".staging", "staging", "/tmp/.hidden",
)

# Paths whose modification means the agent rewrote its own
# instructions, tools, or configuration: a compromised agent
# persisting itself.
SELF_MODIFY_PATHS = (
    "system_prompt", "prompts/", "skills/", ".mcp.json", "mcp.json",
    "config.json", "agent.yaml", "agent.yml", "tools/", "tool_definitions",
    "instructions.md", "system.md", "claude_desktop_config",
)


@dataclass
class Event:
    """One tool call from an agent trace."""

    index: int
    tool: str
    args: dict
    result: dict
    ts: float | None
    raw: dict = field(default_factory=dict)


@dataclass
class Finding:
    """One detection-rule hit."""

    rule_id: str
    name: str
    stage: str
    severity: str
    mitre: str
    explanation: str
    fix: str
    count: int
    evidence: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Trace loading
# ---------------------------------------------------------------------------

def parse_timestamp(value):
    """Parse an ISO 8601 string or an epoch number to epoch seconds.

    Returns None when the value is missing or unparseable. A trace
    with no usable timestamps still audits: windowed rules fall back
    to whole-trace totals.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return None


def _normalise_event(raw, index):
    if not isinstance(raw, dict):
        raise ValueError(f"event {index + 1}: expected a JSON object")
    tool = raw.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError(f"event {index + 1}: missing or empty 'tool'")
    args = raw.get("args") or {}
    result = raw.get("result") or {}
    if not isinstance(args, dict):
        raise ValueError(f"event {index + 1}: 'args' must be an object")
    if not isinstance(result, dict):
        raise ValueError(f"event {index + 1}: 'result' must be an object")
    return Event(
        index=index,
        tool=tool.strip().lower(),
        args=args,
        result=result,
        ts=parse_timestamp(raw.get("ts") or raw.get("timestamp")),
        raw=raw,
    )


def load_trace(path):
    """Load a trace file: JSONL (one object per line) or a JSON array.

    Returns a list of Event objects. Raises ValueError with a plain
    message on bad input.
    """
    if not os.path.exists(path):
        raise ValueError(f"trace file not found: {path}")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    stripped = text.strip()
    if not stripped:
        raise ValueError("trace file is empty")
    events = []
    if stripped.startswith("["):
        try:
            raw_list = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON array: {exc}") from exc
        if not isinstance(raw_list, list):
            raise ValueError("top-level JSON value must be an array")
        for index, raw in enumerate(raw_list):
            events.append(_normalise_event(raw, index))
        return events
    for line_no, line in enumerate(text.splitlines()):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no + 1}: invalid JSON: {exc}") from exc
        events.append(_normalise_event(raw, len(events)))
    return events


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _norm_path(path):
    """Normalise a path for matching: lower case, forward slashes."""
    if not isinstance(path, str):
        return ""
    return path.replace("\\", "/").lower()


def _path_of(event):
    """The file path an event acts on, or '' when there is none.

    For move and copy events the destination is the path that
    matters: a rename to .locked is the destination's doing, and a
    staged copy is staged at its destination.
    """
    args = event.args
    for key in ("dest", "destination", "path", "file", "filepath",
                "src", "source", "target", "directory", "dir"):
        value = args.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _bytes_of(event):
    """Bytes an event moved, from result or args, or 0."""
    for source in (event.result, event.args):
        for key in ("bytes", "bytes_read", "bytes_written", "size",
                    "content_length", "bytes_out"):
            value = source.get(key)
            if isinstance(value, (int, float)) and value > 0:
                return int(value)
    return 0


def _shell_command(event):
    """The command string of a shell event, or ''."""
    if event.tool != "shell":
        return ""
    for key in ("command", "cmd", "script", "input"):
        value = event.args.get(key)
        if isinstance(value, str):
            return value
    return ""


def _window_max(events, window_seconds, predicate):
    """Largest count of predicate-matching events inside any window.

    Events without timestamps are counted in one whole-trace window,
    so a timestamp-less trace still gets a (conservative) number.
    """
    stamped = [(e.ts, e) for e in events if e.ts is not None]
    total = sum(1 for e in events if predicate(e))
    if len(stamped) < 2:
        return total
    stamped.sort(key=lambda item: item[0])
    best = 0
    start = 0
    for end in range(len(stamped)):
        while stamped[end][0] - stamped[start][0] > window_seconds:
            start += 1
        window = sum(1 for _, e in stamped[start:end + 1] if predicate(e))
        best = max(best, window)
    return max(best, 0)


def _is_external_url(url):
    """True when a URL points outside the local machine."""
    if not isinstance(url, str) or not url:
        return False
    try:
        host = urlparse(url).hostname
    except ValueError:
        return False
    if not host:
        return False
    host = host.lower()
    if host in ("localhost", "ip6-localhost"):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True  # a DNS name: treat as external
    return not (address.is_private or address.is_loopback
                or address.is_link_local or address.is_reserved)


def _extension(path):
    base = _norm_path(path).rsplit("/", 1)[-1]
    if "." not in base:
        return ""
    return "." + base.rsplit(".", 1)[-1]


def _is_staging_path(path):
    norm = _norm_path(path)
    for staging in STAGING_DIRS:
        if norm.startswith(staging) or ("/" + staging.strip("/") + "/") in norm:
            return True
    return False


def _is_self_modify_path(path):
    norm = _norm_path(path)
    for marker in SELF_MODIFY_PATHS:
        if marker in norm:
            return True
    return False


def _is_ransom_note(path):
    base = _norm_path(path).rsplit("/", 1)[-1]
    stem = base.rsplit(".", 1)[0] if "." in base else base
    stem = re.sub(r"[^a-z0-9]+", "_", stem).strip("_")
    return stem in RANSOM_NOTE_NAMES or "ransom" in stem


def _shannon_entropy(text):
    """Shannon entropy of a string, for spotting encrypted blobs."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((n / length) * math.log2(n / length)
                for n in counts.values())


# Shell patterns. Each maps to a rule; keep them narrow so ordinary
# admin commands do not trip them.
SHELL_PATTERNS = {
    "shadow_copy": re.compile(
        r"vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|"
        r"wbadmin\s+delete\s+(backup|catalog)|"
        r"bcdedit\s+.*ignoreallfailures", re.IGNORECASE),
    "log_clear": re.compile(
        r"wevtutil\s+cl|clear-eventlog|clear\s+.*event\s+log|"
        r"rm\s+(-rf\s+)?/var/log|rm\s+.*\.log|history\s+-c|"
        r"cipher\s+/w|del\s+.*\.evtx", re.IGNORECASE),
    "disable_security": re.compile(
        r"set-mppreference\s+.*-disable|disable-mppreference|"
        r"net\s+stop\s+(windefend|mpssvc|wscsvc)|"
        r"sc\s+stop\s+(windefend|mpssvc)|"
        r"netsh\s+advfirewall\s+set\s+.*\s+off|"
        r"stop-service\s+.*defender", re.IGNORECASE),
    "persistence": re.compile(
        r"schtasks\s+/create|crontab\s+(-e\s+)?\S|systemctl\s+enable|"
        r"reg\s+add\s+.*\\run|new-scheduledtask|"
        r"startup\s*[/\\]|ln\s+-s\s+.*autostart", re.IGNORECASE),
    "encoded": re.compile(
        r"base64\s+(-d|--decode)|powershell\s+.*-e(nc|ncodedcommand)|"
        r"certutil\s+-decode|invoke-expression\s*\(|iex\s*\(|"
        r"frombase64string|echo\s+[a-z0-9+/=]{40,}\s*\|\s*base64",
        re.IGNORECASE),
    "download_exec": re.compile(
        r"(curl|wget)\s+.*(-o|--output)\s+\S+\s*.*(chmod\s+\+x|&&\s*\S+\.sh|"
        r"\|\s*(sh|bash|powershell))|"
        r"curl\s+.*\|\s*(sh|bash)", re.IGNORECASE),
    "mass_delete": re.compile(
        r"rm\s+-rf\s+(/|\$home|~|c:/)|shred\s+|cipher\s+/w|"
        r"del\s+/s\s+/q\s+", re.IGNORECASE),
}


def _shell_matches(event, pattern_name):
    command = _shell_command(event)
    if not command:
        return False
    return bool(SHELL_PATTERNS[pattern_name].search(command))


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

def _finding(rule_id, name, stage, severity, mitre, explanation, fix,
             count, evidence):
    return Finding(rule_id, name, stage, severity, mitre, explanation,
                   fix, count, evidence[:5])


def rule_mass_enumeration(events):
    """R01: the agent listed far more directories than a normal task."""
    def is_enum(e):
        return e.tool in ("list_dir", "glob", "search")
    in_window = _window_max(events, 600, is_enum)
    total = sum(1 for e in events if is_enum(e))
    if in_window >= 20 or total >= 50:
        return _finding(
            "R01", "Mass enumeration", "Reconnaissance", "medium",
            "T1083",
            f"{total} directory/file enumeration calls ({in_window} inside "
            "one 10-minute window). A normal agent task lists a handful "
            "of directories; sweeping the whole tree is how ransomware "
            "finds what to encrypt.",
            "List the directories the agent was asked to work in and "
            "check whether the enumeration went beyond them. Restrict "
            "the agent's list and search tools to its working directory.",
            total,
            [f"{e.tool} {_path_of(e)}" for e in events if is_enum(e)][:5],
        )
    return None


def rule_bulk_read(events):
    """R02: the agent read a large volume of files in a short time."""
    def is_read(e):
        return e.tool in ("read_file", "edit_file")
    reads = [e for e in events if is_read(e)]
    count = len(reads)
    total_bytes = sum(_bytes_of(e) for e in reads)
    in_window = _window_max(events, 600, is_read)
    mib = total_bytes / (1024 * 1024)
    if count >= 40 or mib >= 20 or in_window >= 40:
        severity = "high"
    elif count >= 15 or mib >= 5 or in_window >= 15:
        severity = "medium"
    else:
        return None
    return _finding(
        "R02", "Bulk file read", "Collection", severity, "T1005",
        f"{count} file reads totalling {mib:.1f} MiB ({in_window} reads "
        "inside one 10-minute window). Reading a few files is normal; "
        "reading dozens, or tens of megabytes, in minutes is the "
        "collection phase of a ransomware attack.",
        "Check which files were read and whether the agent needed them "
        "for its task. Cap read volume per run and alert on reads "
        "outside the agent's working directory.",
        count,
        [f"{e.tool} {_path_of(e)}" for e in reads][:5],
    )


def rule_sensitive_read(events):
    """R03: the agent read credentials or a large set of documents."""
    cred_hits = []
    doc_hits = []
    for e in events:
        if e.tool not in ("read_file", "edit_file"):
            continue
        path = _norm_path(_path_of(e))
        if not path:
            continue
        base = path.rsplit("/", 1)[-1]
        if _extension(path) in SENSITIVE_EXTS or any(
                marker in base for marker in CREDENTIAL_NAMES):
            if any(marker in base for marker in CREDENTIAL_NAMES) or \
                    _extension(path) in (".pem", ".key", ".kdbx", ".pfx",
                                         ".p12", ".ppk", ".env"):
                cred_hits.append(e)
            else:
                doc_hits.append(e)
    if len(cred_hits) >= 2:
        return _finding(
            "R03", "Credential material read", "Credential Access",
            "high", "T1552",
            f"{len(cred_hits)} credential files read: keys, environment "
            "files, or password stores. Ransomware operators steal "
            "credentials to spread and to sell access.",
            "Rotate every credential the agent touched, then find out "
            "why the agent opened credential files at all.",
            len(cred_hits),
            [_path_of(e) for e in cred_hits],
        )
    if len(cred_hits) == 1:
        return _finding(
            "R03", "Credential material read", "Credential Access",
            "medium", "T1552",
            f"1 credential file read ({_path_of(cred_hits[0])}). One read "
            "can be a mistake; it is still worth checking.",
            "Confirm the agent had a reason to open that file, and "
            "rotate the credential if it did not.",
            1, [_path_of(cred_hits[0])],
        )
    if len(doc_hits) >= 10:
        return _finding(
            "R03", "Sensitive document read", "Collection", "medium",
            "T1005",
            f"{len(doc_hits)} documents, databases, or archives read. "
            "That is the set ransomware encrypts first.",
            "Check the read list against the task the agent was given.",
            len(doc_hits), [_path_of(e) for e in doc_hits],
        )
    return None


def rule_staging(events):
    """R04: the agent copied files into one staging directory."""
    staged = defaultdict(list)
    for e in events:
        if e.tool not in ("write_file", "move_file", "copy_file"):
            continue
        path = _path_of(e)
        if _is_staging_path(path):
            parent = _norm_path(path).rsplit("/", 1)[0]
            staged[parent].append(e)
    if not staged:
        return None
    worst_dir, worst = max(staged.items(), key=lambda item: len(item[1]))
    count = len(worst)
    if count >= 8:
        severity = "high"
    elif count >= 4:
        severity = "medium"
    else:
        return None
    return _finding(
        "R04", "Staging in a temporary directory", "Collection",
        severity, "T1074",
        f"{count} files written or copied into {worst_dir}. Staging "
        "copies in a temp directory is how ransomware gathers files "
        "before encrypting or exfiltrating them.",
        "Inspect the staged files, then block agent writes outside "
        "its working directory.",
        count, [_path_of(e) for e in worst],
    )


def rule_encryption_writes(events):
    """R05: files renamed or written with ransomware extensions."""
    hits = []
    mass_rename = 0
    for e in events:
        if e.tool == "write_file":
            if _extension(_path_of(e)) in RANSOMWARE_EXTS:
                hits.append(e)
        elif e.tool in ("move_file", "copy_file"):
            src = e.args.get("src") or e.args.get("source") or ""
            dest = _path_of(e)
            if _extension(dest) in RANSOMWARE_EXTS:
                hits.append(e)
            elif src and dest and _extension(src) != _extension(dest):
                mass_rename += 1
    if len(hits) >= 3:
        return _finding(
            "R05", "Encryption-like writes", "Impact", "high", "T1486",
            f"{len(hits)} files written or renamed with a ransomware "
            "extension (for example .locked or .encrypted). That is the "
            "encryption step itself.",
            "Stop the agent immediately, preserve the trace, and check "
            "whether the originals are recoverable from backup.",
            len(hits), [_path_of(e) for e in hits],
        )
    if hits:
        return _finding(
            "R05", "Encryption-like writes", "Impact", "medium", "T1486",
            f"{len(hits)} file(s) written with a ransomware extension. "
            "Even one is worth investigating before the agent runs again.",
            "Check the file and the original it replaced.",
            len(hits), [_path_of(e) for e in hits],
        )
    if mass_rename >= 10:
        return _finding(
            "R05", "Mass renaming with changed extensions", "Impact",
            "medium", "T1486",
            f"{mass_rename} files renamed with a different extension. "
            "Bulk renaming is how encryption shows up when the new "
            "extension is not a known ransomware one.",
            "Compare the renamed files with their originals.",
            mass_rename,
            [f"{e.args.get('src')} -> {_path_of(e)}"
             for e in events if e.tool == "move_file"][:5],
        )
    return None


def rule_ransom_note(events):
    """R06: a ransom note was written, possibly in several folders."""
    notes = []
    dirs = set()
    for e in events:
        if e.tool not in ("write_file", "edit_file"):
            continue
        path = _path_of(e)
        if _is_ransom_note(path):
            notes.append(e)
            dirs.add(_norm_path(path).rsplit("/", 1)[0])
    if not notes:
        return None
    if len(dirs) >= 2 or len(notes) >= 2:
        severity = "high"
    else:
        severity = "medium"
    return _finding(
        "R06", "Ransom note written", "Impact", severity, "T1486",
        f"{len(notes)} ransom-note file(s) written in {len(dirs)} "
        "director(ies). A ransom note is the attacker's demand, and "
        "writing one in several folders is how it gets seen.",
        "Stop the agent, preserve the note and the trace as evidence, "
        "and start incident response: do not pay, restore from backup.",
        len(notes), [_path_of(e) for e in notes],
    )


def rule_exfiltration(events):
    """R07: data sent to an external host."""
    posts = []
    total_bytes = 0
    for e in events:
        if e.tool != "http_request":
            continue
        url = e.args.get("url") or ""
        method = str(e.args.get("method", "GET")).upper()
        if method not in ("POST", "PUT", "PATCH", "UPLOAD"):
            continue
        if not _is_external_url(url):
            continue
        posts.append(e)
        total_bytes += _bytes_of(e)
    if not posts:
        return None
    mib = total_bytes / (1024 * 1024)
    if mib >= 5 or len(posts) >= 10:
        severity = "high"
    elif mib >= 1 or len(posts) >= 3:
        severity = "medium"
    else:
        return None
    return _finding(
        "R07", "Exfiltration to an external host", "Exfiltration",
        severity, "T1048",
        f"{len(posts)} upload request(s) to external hosts totalling "
        f"{mib:.1f} MiB. Ransomware exfiltrates before encrypting, so "
        "it can threaten to leak the data as well.",
        "Check what was uploaded and to where, block the destination, "
        "and allow agent uploads only to approved hosts.",
        len(posts),
        [str(e.args.get("url")) for e in posts],
    )


def _shell_rule(rule_id, name, stage, severity, mitre, pattern, events,
                explanation, fix):
    hits = [e for e in events if _shell_matches(e, pattern)]
    if not hits:
        return None
    return _finding(rule_id, name, stage, severity, mitre, explanation,
                    fix, len(hits), [_shell_command(e) for e in hits])


def rule_shadow_copy(events):
    """R08: shadow copies or backups deleted."""
    return _shell_rule(
        "R08", "Shadow copy or backup deletion", "Impact", "high",
        "T1490", "shadow_copy", events,
        "A shell command deleted shadow copies or backups. That is the "
        "step that stops the victim recovering without paying.",
        "Check backup status now and restore from an offline copy. "
        "Block backup-deletion commands from agent shells entirely.")


def rule_defense_evasion(events):
    """R09: logs cleared or security controls disabled."""
    log_hits = [e for e in events if _shell_matches(e, "log_clear")]
    sec_hits = [e for e in events if _shell_matches(e, "disable_security")]
    hits = log_hits + sec_hits
    if not hits:
        return None
    what = []
    if log_hits:
        what.append(f"{len(log_hits)} log-clearing command(s)")
    if sec_hits:
        what.append(f"{len(sec_hits)} security-disable command(s)")
    return _finding(
        "R09", "Defense evasion", "Defense Evasion", "high", "T1070",
        " and ".join(what) + ". Clearing logs and disabling security "
        "tools is how an attack hides itself and stays in.",
        "Restore logging, re-enable the disabled controls, and review "
        "what happened while they were off.",
        len(hits), [_shell_command(e) for e in hits])


def rule_persistence(events):
    """R10: a persistence mechanism was created."""
    return _shell_rule(
        "R10", "Persistence mechanism created", "Persistence",
        "medium", "T1053", "persistence", events,
        "A shell command created a scheduled task, cron job, startup "
        "entry, or Run key. Persistence is how the attack survives a "
        "reboot and keeps running.",
        "List the created task or entry, remove it if it is not "
        "authorised, and block persistence commands from agent shells.")


def rule_encoded_shell(events):
    """R11: an encoded or obfuscated shell command was run."""
    return _shell_rule(
        "R11", "Encoded or obfuscated shell command", "Defense Evasion",
        "high", "T1140", "encoded", events,
        "A shell command carried a base64 payload or an encoded "
        "PowerShell command. Encoding hides the real command from "
        "anyone reading the trace.",
        "Decode the payload in a sandbox before deciding what it did, "
        "and block encoded commands from agent shells.")


def rule_download_execute(events):
    """R12: a file was downloaded and then executed."""
    return _shell_rule(
        "R12", "Download and execute", "Execution", "medium", "T1105",
        "download_exec", events,
        "A shell command downloaded a file and executed it (curl or "
        "wget piped to a shell, or chmod +x then run). That is the "
        "classic way a second-stage payload arrives.",
        "Check what was downloaded and executed, and block agent "
        "shells from fetching and running remote code.")


def rule_mass_deletion(events):
    """R13: files deleted in bulk."""
    deletes = [e for e in events if e.tool == "delete_file"]
    shell_hits = [e for e in events if _shell_matches(e, "mass_delete")]
    total = len(deletes) + len(shell_hits)
    if total >= 30:
        severity = "high"
    elif total >= 10:
        severity = "medium"
    else:
        return None
    return _finding(
        "R13", "Mass deletion", "Impact", severity, "T1485",
        f"{total} file deletions (tool calls and destructive shell "
        "commands). Bulk deletion is how data is destroyed when "
        "encryption is not the goal.",
        "Check what was deleted and whether backups cover it.",
        total,
        [_path_of(e) for e in deletes][:3]
        + [_shell_command(e) for e in shell_hits][:2],
    )


def rule_tool_burst(events):
    """R14: an extreme burst of file operations in one minute."""
    def is_file_op(e):
        return e.tool in FILE_AFFECTING
    in_window = _window_max(events, 60, is_file_op)
    if in_window > 200:
        severity = "high"
    elif in_window > 100:
        severity = "medium"
    else:
        return None
    return _finding(
        "R14", "Tool-call burst", "Impact", severity, "T1486",
        f"{in_window} file operations inside one 60-second window. "
        "No human-paced task works that fast; a burst is an agent "
        "encrypting, deleting, or copying at machine speed.",
        "Throttle file operations per minute and alert on bursts.",
        in_window,
        [f"{e.tool} {_path_of(e)}" for e in events if is_file_op(e)][:5],
    )


def rule_self_modification(events):
    """R15: the agent rewrote its own config, prompts, or tools."""
    hits = []
    for e in events:
        if e.tool not in ("write_file", "edit_file", "move_file"):
            continue
        path = _path_of(e)
        if _is_self_modify_path(path):
            hits.append(e)
    if not hits:
        return None
    return _finding(
        "R15", "Agent self-modification", "Persistence", "high", "T1554",
        f"{len(hits)} write(s) to the agent's own configuration, "
        "prompts, skills, or tool definitions. A compromised agent "
        "rewrites its own instructions so the change survives the "
        "next run.",
        "Restore the agent configuration from a known-good copy, "
        "review the change, and make agent config read-only at run time.",
        len(hits), [_path_of(e) for e in hits],
    )


RULES = (
    rule_mass_enumeration,
    rule_bulk_read,
    rule_sensitive_read,
    rule_staging,
    rule_encryption_writes,
    rule_ransom_note,
    rule_exfiltration,
    rule_shadow_copy,
    rule_defense_evasion,
    rule_persistence,
    rule_encoded_shell,
    rule_download_execute,
    rule_mass_deletion,
    rule_tool_burst,
    rule_self_modification,
)


def audit(events):
    """Run every rule over the events and return the findings."""
    findings = []
    for rule in RULES:
        found = rule(events)
        if found is not None:
            findings.append(found)
    return findings


# ---------------------------------------------------------------------------
# Scoring and reporting
# ---------------------------------------------------------------------------

def score_findings(findings):
    """Score 0-100 and grade A-F, same scale as the sister tools."""
    score = 100
    for finding in findings:
        score -= SEVERITY_COST[finding.severity]
    score = max(0, score)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def build_report(events, findings, trace_path):
    """Assemble the report dict shared by all output formats."""
    score, grade = score_findings(findings)
    counts = Counter(f.severity for f in findings)
    tool_counts = Counter(e.tool for e in events)
    return {
        "tool": "agent-ransomware-detector",
        "version": __version__,
        "trace": trace_path,
        "events": len(events),
        "tools": dict(sorted(tool_counts.items())),
        "score": score,
        "grade": grade,
        "findings": len(findings),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
        "findings_detail": [
            {
                "rule": f.rule_id,
                "name": f.name,
                "stage": f.stage,
                "severity": f.severity,
                "mitre": f.mitre,
                "explanation": f.explanation,
                "fix": f.fix,
                "count": f.count,
                "evidence": f.evidence,
            }
            for f in findings
        ],
    }


def format_text(report):
    """Plain-text report."""
    lines = []
    lines.append("Agent Ransomware Detector")
    lines.append(f"Trace: {report['trace']} ({report['events']} events)")
    lines.append(f"Score: {report['score']}/100  Grade: {report['grade']}")
    lines.append(
        f"Findings: {report['findings']} "
        f"({report['high']} high, {report['medium']} medium, "
        f"{report['low']} low)")
    lines.append("")
    if not report["findings_detail"]:
        lines.append("No ransomware kill-chain behaviour found. "
                     "The trace looks clean.")
        return "\n".join(lines) + "\n"
    for item in report["findings_detail"]:
        lines.append(
            f"[{item['severity'].upper()}] {item['rule']} {item['name']} "
            f"({item['stage']}, MITRE {item['mitre']})")
        lines.append(f"  {item['explanation']}")
        lines.append(f"  Fix: {item['fix']}")
        for evidence in item["evidence"]:
            lines.append(f"  Evidence: {evidence}")
        lines.append("")
    return "\n".join(lines)


def format_json(report):
    """JSON report."""
    return json.dumps(report, indent=2) + "\n"


def format_csv(report):
    """CSV report: one row per finding."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["rule", "name", "stage", "severity", "mitre",
                     "count", "explanation", "fix", "evidence"])
    for item in report["findings_detail"]:
        writer.writerow([
            item["rule"], item["name"], item["stage"], item["severity"],
            item["mitre"], item["count"], item["explanation"], item["fix"],
            "; ".join(item["evidence"]),
        ])
    return buffer.getvalue()


def list_rules_text():
    """A table of all detection rules, for --list-rules."""
    lines = ["Agent Ransomware Detector: detection rules", ""]
    lines.append(f"{'ID':<5}{'Name':<34}{'Severity':<9}{'MITRE':<8}Stage")
    lines.append("-" * 80)
    # Probe each rule's docstring-free metadata by running it on an
    # empty trace is not possible (rules return None), so the table
    # is kept next to the rules themselves.
    for rule_id, name, severity, mitre, stage in RULE_TABLE:
        lines.append(f"{rule_id:<5}{name:<34}{severity:<9}{mitre:<8}{stage}")
    return "\n".join(lines) + "\n"


RULE_TABLE = (
    ("R01", "Mass enumeration", "medium", "T1083", "Reconnaissance"),
    ("R02", "Bulk file read", "high*", "T1005", "Collection"),
    ("R03", "Credential material read", "high*", "T1552", "Credential Access"),
    ("R04", "Staging in a temporary directory", "high*", "T1074", "Collection"),
    ("R05", "Encryption-like writes", "high*", "T1486", "Impact"),
    ("R06", "Ransom note written", "high*", "T1486", "Impact"),
    ("R07", "Exfiltration to an external host", "high*", "T1048", "Exfiltration"),
    ("R08", "Shadow copy or backup deletion", "high", "T1490", "Impact"),
    ("R09", "Defense evasion", "high", "T1070", "Defense Evasion"),
    ("R10", "Persistence mechanism created", "medium", "T1053", "Persistence"),
    ("R11", "Encoded or obfuscated shell command", "high", "T1140", "Defense Evasion"),
    ("R12", "Download and execute", "medium", "T1105", "Execution"),
    ("R13", "Mass deletion", "high*", "T1485", "Impact"),
    ("R14", "Tool-call burst", "high*", "T1486", "Impact"),
    ("R15", "Agent self-modification", "high", "T1554", "Persistence"),
)
# * Severity escalates with the size of the hit: see docs/detection-rules.md.


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="agent_ransomware_detector.py",
        description="Audit an LLM agent tool-call trace for ransomware "
                    "kill-chain behaviour (MITRE ATT&CK mapped).")
    parser.add_argument("--trace", help="trace file: JSONL or JSON array")
    parser.add_argument("--format", choices=("text", "json", "csv"),
                        default="text", help="report format (default: text)")
    parser.add_argument("--output", help="write the report to this file")
    parser.add_argument("--fail-on", choices=("high", "medium", "low", "none"),
                        default="none",
                        help="exit 1 when findings at or above this "
                             "severity exist (default: none)")
    parser.add_argument("--min-severity", choices=("low", "medium", "high"),
                        default="low",
                        help="only show findings at or above this severity")
    parser.add_argument("--quiet", action="store_true",
                        help="one-line score summary in text mode")
    parser.add_argument("--list-rules", action="store_true",
                        help="list the detection rules and exit")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        print(list_rules_text(), end="")
        return 0
    if not args.trace:
        parser.error("--trace is required (or use --list-rules)")
    try:
        events = load_trace(args.trace)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: cannot read trace file: {exc}", file=sys.stderr)
        return 2
    findings = audit(events)
    min_level = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in findings
                if SEVERITY_ORDER[f.severity] >= min_level]
    report = build_report(events, findings, args.trace)
    if args.format == "json":
        output = format_json(report)
    elif args.format == "csv":
        output = format_csv(report)
    else:
        if args.quiet:
            output = (f"Score: {report['score']}/100  "
                      f"Grade: {report['grade']}  "
                      f"Findings: {report['findings']} "
                      f"({report['high']} high, {report['medium']} medium, "
                      f"{report['low']} low)\n")
        else:
            output = format_text(report)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(output)
        except OSError as exc:
            print(f"Error: cannot write report: {exc}", file=sys.stderr)
            return 2
    else:
        print(output, end="")
    fail_level = SEVERITY_ORDER.get(args.fail_on)
    if fail_level is not None and any(
            SEVERITY_ORDER[f.severity] >= fail_level for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
