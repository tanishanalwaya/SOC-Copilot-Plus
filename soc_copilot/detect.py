"""Rule-based detections for Linux auth logs and web access logs."""
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
BRUTE_FORCE_COUNT = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=5)

SYSLOG = re.compile(r"^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)\s+\S+\s+(.*)$")
FAILED = re.compile(r"sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED = re.compile(r"sshd\[\d+\]: Accepted \S+ for (\S+) from (\S+) port")
NEW_USER = re.compile(r"useradd\[\d+\]: new user: name=([^,\s]+)")
SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=(.*)$")
WEB = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(?:[A-Z]+) (\S+)[^"]*" (\d{3})')

RISKY_COMMANDS = re.compile(r"/etc/shadow|history -c|rm .*/var/log|(curl|wget)[^|]*\|\s*(ba)?sh|chmod \+s")
WEB_ATTACKS = {
    "SQL injection attempt": re.compile(r"union\s+select|or\s+1=1|sleep\(\d+\)", re.I),
    "Path traversal attempt": re.compile(r"\.\./|/etc/passwd", re.I),
    "Cross-site scripting attempt": re.compile(r"<script", re.I),
}


@dataclass
class Finding:
    severity: str
    title: str
    technique: str
    source: str
    action: str
    evidence: list = field(default_factory=list)


def _time(stamp):
    # Syslog has no year; 2000 is a leap year, so 29 Feb parses.
    return datetime.strptime("2000 " + " ".join(stamp.split()), "%Y %b %d %H:%M:%S")


def analyze(lines):
    findings = []
    failures = defaultdict(list)  # ip -> [(time, line)]
    brute_forced = {}             # ip -> Finding
    web = {}                      # (title, ip) -> Finding

    for raw in lines:
        line = raw.rstrip("\n")
        web_match = WEB.match(line)
        if web_match:
            ip, path, status = web_match.groups()
            decoded = unquote_plus(path)
            for title, pattern in WEB_ATTACKS.items():
                if pattern.search(decoded):
                    finding = web.get((title, ip))
                    if finding is None:
                        finding = web[(title, ip)] = Finding(
                            "medium", title, "T1190 Exploit Public-Facing Application", ip,
                            "Block the IP and check that the targeted page validates input.")
                        findings.append(finding)
                    if status.startswith("2"):
                        finding.severity = "high"
                    finding.evidence.append(line)
            continue

        syslog = SYSLOG.match(line)
        if not syslog:
            continue
        stamp, message = syslog.groups()

        if m := FAILED.search(message):
            ip, now = m.group(2), _time(stamp)
            recent = [(t, l) for t, l in failures[ip] if now - t <= BRUTE_FORCE_WINDOW]
            recent.append((now, line))
            failures[ip] = recent
            if ip in brute_forced:
                brute_forced[ip].evidence.append(line)
            elif len(recent) >= BRUTE_FORCE_COUNT:
                brute_forced[ip] = Finding(
                    "high", "SSH brute force", "T1110 Brute Force", ip,
                    "Block the IP, require SSH keys and rate-limit logins.",
                    [l for _, l in recent])
                findings.append(brute_forced[ip])
        elif m := ACCEPTED.search(message):
            user, ip = m.groups()
            if ip in brute_forced:
                findings.append(Finding(
                    "critical", f"Login as '{user}' succeeded after brute force", "T1078 Valid Accounts", ip,
                    f"Isolate the host, end sessions for '{user}' and reset its credentials.", [line]))
        elif m := NEW_USER.search(message):
            findings.append(Finding(
                "medium", f"New user account '{m.group(1)}'", "T1136 Create Account", "local",
                "Confirm the account was approved; disable it if not.", [line]))
        elif m := SUDO.search(message):
            user, command = m.groups()
            if RISKY_COMMANDS.search(command):
                findings.append(Finding(
                    "high", f"Risky sudo command by '{user}'", "T1059 Command and Scripting Interpreter", "local",
                    "Ask the user to confirm the command and review the session.", [line]))

    return sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])


def report(findings):
    out = ["# SOC Copilot+ Incident Report", "", f"**Findings:** {len(findings)}", ""]
    if not findings:
        out.append("No rule matched. This does not prove the system is clean.")
    for number, f in enumerate(findings, 1):
        out += [f"## {number}. [{f.severity.upper()}] {f.title}",
                f"- **Source:** {f.source}",
                f"- **MITRE ATT&CK:** {f.technique}",
                f"- **Action:** {f.action}",
                f"- **Evidence ({len(f.evidence)} lines, first 3):**", ""]
        out += [f"      {line}" for line in f.evidence[:3]]
        out.append("")
    return "\n".join(out)
