# SOC-Copilot-Plus

SOC Copilot+ | AI-Powered Security Operations & Incident Investigation Platform

An early version: a command-line agent that reads security logs, flags suspicious activity and writes an incident report.

## Run it

Needs Python 3.8 or newer. No packages are needed for rule-based detection.

```bash
python3 -m soc_copilot samples/auth.log samples/access.log
```

## AI investigation (optional)

Claude searches the logs with read-only tools and explains the incident. This needs an Anthropic API key (billed separately), and log lines are sent to the API, so do not use it on logs you may not share.

```bash
pip install -r requirements-ai.txt
export ANTHROPIC_API_KEY="your-key"   # never commit this
python3 -m soc_copilot samples/auth.log --ai
```

## What it detects

| Detection | MITRE ATT&CK |
| --- | --- |
| SSH brute force (5 failures in 5 minutes) | T1110 |
| Successful login after brute force | T1078 |
| New user account | T1136 |
| Risky sudo command | T1059 |
| SQL injection, path traversal, XSS attempts | T1190 |

Supports Linux `auth.log` (classic syslog timestamps) and Nginx/Apache access logs. The sample logs are made up.

## Tests

```bash
python3 -m unittest discover -s tests
```
