# Security Policy

This is a personal home-lab learning project for detection engineering, not production
software. It contains Wazuh detection rules, MITRE ATT&CK attack-simulation references, and
a local log-triage script, all intended for education and demonstration.

## Reporting a vulnerability

If you spot a security issue in this repository — for example a committed secret, an unsafe
example, or a bug in the triage script — please report it one of these ways:

- Open a **private vulnerability report** via the repository's **Security** tab
  (Report a vulnerability), or
- Open a regular **issue** for anything that isn't itself sensitive.

Please don't include real credentials, tokens, or private IP/host details in a public issue.

## Scope and intent

- The detection rules and attack-technique references are for defensive, educational use.
  The Atomic Red Team tests referenced here should only be run in an isolated lab you own.
- All credentials, IP addresses, and machine identifiers in this repository are placeholders
  or have been redacted. If you believe a real secret was committed, please report it
  privately (above) rather than opening a public issue.
