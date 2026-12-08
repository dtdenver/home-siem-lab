#!/usr/bin/env python3
"""
triage.py - Local AI triage for Wazuh alerts.

Pulls high-severity alerts from the Wazuh indexer, de-duplicates them, sends each
distinct alert to a local Ollama model for a plain-English assessment, and writes
a dated Markdown report. Nothing leaves the local network: the logs go to Ollama
on this machine, not to any cloud service.

Usage:
    python3 triage.py                      # last 24h, rule level >= 12
    python3 triage.py --hours 1            # last hour only
    python3 triage.py --min-level 10       # include lower-severity alerts
    python3 triage.py --model gemma3:4b    # use the lighter model
    python3 triage.py --exclude-rules 61634,61638,92058   # drop known-noisy rules
"""

import argparse
import datetime as dt
import os
import pathlib
import sys

import requests
import urllib3

# The Wazuh indexer uses a self-signed certificate on a home network, so we skip
# verification for this one host and silence the resulting warning.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HERE = pathlib.Path(__file__).resolve().parent


def load_env(path: pathlib.Path) -> None:
    """Minimal .env loader so we need no extra dependency. Does not overwrite
    variables already set in the real environment."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def get_config() -> dict:
    load_env(HERE / ".env")
    password = os.environ.get("WAZUH_PASSWORD")
    if not password:
        sys.exit(
            "WAZUH_PASSWORD is not set. Copy .env.example to .env and fill it in,\n"
            "or run:  export WAZUH_PASSWORD='your-password'"
        )
    return {
        "wazuh_url": os.environ.get("WAZUH_URL", "https://192.168.1.200:9200"),
        "wazuh_user": os.environ.get("WAZUH_USER", "admin"),
        "wazuh_password": password,
        "ollama_url": os.environ.get("OLLAMA_URL", "http://localhost:11434"),
        "ollama_model": os.environ.get("OLLAMA_MODEL", "llama3:latest"),
    }


def fetch_alerts(cfg: dict, hours: int, min_level: int, limit: int) -> list:
    """Query the Wazuh indexer for recent high-severity alerts."""
    query = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"rule.level": {"gte": min_level}}},
                    {"range": {"timestamp": {"gte": f"now-{hours}h"}}},
                ]
            }
        },
    }
    url = f"{cfg['wazuh_url']}/wazuh-alerts-*/_search"
    try:
        resp = requests.get(
            url,
            auth=(cfg["wazuh_user"], cfg["wazuh_password"]),
            json=query,
            verify=False,
            timeout=30,
        )
        resp.raise_for_status()
    except requests.exceptions.RequestException as exc:
        sys.exit(f"Could not reach the Wazuh indexer at {cfg['wazuh_url']}: {exc}")
    hits = resp.json().get("hits", {}).get("hits", [])
    return [h["_source"] for h in hits]


def fields_of(alert: dict) -> dict:
    """Pull the fields worth triaging out of a large raw alert. Handles the
    different field names used by different Windows event types (e.g. Event 11
    FileCreate uses targetFilename, Event 10 ProcessAccess uses targetImage)."""
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    data = alert.get("data", {})
    win = data.get("win", {}) if isinstance(data, dict) else {}
    eventdata = win.get("eventdata", {}) if isinstance(win, dict) else {}
    system = win.get("system", {}) if isinstance(win, dict) else {}
    mitre = rule.get("mitre", {})
    return {
        "timestamp": alert.get("timestamp", "n/a"),
        "agent": agent.get("name", "n/a"),
        "rule_id": str(rule.get("id", "n/a")),
        "level": rule.get("level", "n/a"),
        "description": rule.get("description", "n/a"),
        "mitre_id": mitre.get("id", []),
        "mitre_technique": mitre.get("technique", []),
        "mitre_tactic": mitre.get("tactic", []),
        "event_id": system.get("eventID", ""),
        "image": eventdata.get("image", ""),
        "parent_image": eventdata.get("parentImage", ""),
        "command_line": eventdata.get("commandLine", ""),
        "source_image": eventdata.get("sourceImage", ""),
        "target_image": eventdata.get("targetImage", ""),
        "target_filename": eventdata.get("targetFilename", ""),
        "granted_access": eventdata.get("grantedAccess", ""),
        "target_object": eventdata.get("targetObject", ""),
        "target_user": eventdata.get("targetUserName") or eventdata.get("targetUser", ""),
    }


def digest(f: dict) -> str:
    """Format the extracted fields as a compact text block for the model."""
    lines = [
        f"Timestamp: {f['timestamp']}",
        f"Agent: {f['agent']}",
        f"Rule ID: {f['rule_id']}  Level: {f['level']}",
        f"Rule description: {f['description']}",
    ]
    if f["mitre_id"]:
        lines.append(
            f"MITRE (from rule): {f['mitre_id']} {f['mitre_technique']} {f['mitre_tactic']}"
        )
    if f["event_id"]:
        lines.append(f"Windows Event ID: {f['event_id']}")
    for label, key in [
        ("Image", "image"),
        ("Parent image", "parent_image"),
        ("Command line", "command_line"),
        ("Source image", "source_image"),
        ("Target image", "target_image"),
        ("File created", "target_filename"),
        ("Registry target", "target_object"),
        ("Granted access", "granted_access"),
        ("Target user", "target_user"),
    ]:
        if f[key]:
            lines.append(f"{label}: {f[key]}")
    return "\n".join(lines)


def basename(path: str) -> str:
    """Last path component of a Windows path."""
    return path.replace("/", "\\").rsplit("\\", 1)[-1] if path else ""


def dedupe(alerts: list) -> list:
    """Collapse repeated alerts into groups with an occurrence count and time
    span. File-creation alerts (Sysmon Event 11) are collapsed per process, so
    an installer that drops dozens of files becomes one entry with samples,
    instead of dozens of near-identical alerts. Returns groups newest-first."""
    groups = {}
    order = []
    for alert in alerts:
        f = fields_of(alert)
        is_filedrop = bool(f["target_filename"])
        if is_filedrop:
            # Collapse all file drops from the same rule+agent+process together.
            key = (f["rule_id"], f["agent"], f["image"], "FILEDROP")
        else:
            key = (
                f["rule_id"], f["agent"], f["image"], f["command_line"],
                f["target_image"], f["target_object"],
            )
        if key not in groups:
            groups[key] = {
                "fields": f, "count": 1,
                "first": f["timestamp"], "last": f["timestamp"],
                "filedrop": is_filedrop, "samples": [],
            }
            order.append(key)
            if is_filedrop:
                groups[key]["samples"].append(basename(f["target_filename"]))
        else:
            g = groups[key]
            g["count"] += 1
            g["first"] = f["timestamp"]  # alerts arrive newest-first
            if is_filedrop and len(g["samples"]) < 6:
                name = basename(f["target_filename"])
                if name not in g["samples"]:
                    g["samples"].append(name)
    return [groups[k] for k in order]


def ask_ollama(cfg: dict, prompt_template: str, alert_text: str) -> str:
    """Send one alert to the local model and return its assessment."""
    prompt = f"{prompt_template}\n\n--- ALERT ---\n{alert_text}\n--- END ALERT ---\n"
    try:
        resp = requests.post(
            f"{cfg['ollama_url']}/api/generate",
            json={
                "model": cfg["ollama_model"],
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.2},
            },
            timeout=180,
        )
        resp.raise_for_status()
    except requests.exceptions.RequestException as exc:
        return f"_Ollama error: {exc}_"
    return resp.json().get("response", "").strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="Local AI triage for Wazuh alerts.")
    parser.add_argument("--hours", type=int, default=24, help="Look back this many hours (default 24).")
    parser.add_argument("--min-level", type=int, default=12, help="Minimum Wazuh rule level (default 12).")
    parser.add_argument("--limit", type=int, default=200, help="Max raw alerts to pull before de-duping (default 200).")
    parser.add_argument("--model", help="Ollama model to use (overrides OLLAMA_MODEL).")
    parser.add_argument("--exclude-rules", default="", help="Comma-separated rule IDs to skip, e.g. 61634,61638,92058.")
    args = parser.parse_args()

    cfg = get_config()
    if args.model:
        cfg["ollama_model"] = args.model

    excluded = {r.strip() for r in args.exclude_rules.split(",") if r.strip()}
    prompt_template = (HERE / "prompt.txt").read_text()

    print(f"Querying Wazuh for level>={args.min_level} alerts in the last {args.hours}h ...")
    alerts = fetch_alerts(cfg, args.hours, args.min_level, args.limit)
    print(f"Pulled {len(alerts)} raw alert(s).")

    groups = dedupe(alerts)
    if excluded:
        groups = [g for g in groups if g["fields"]["rule_id"] not in excluded]
        print(f"Excluded rules {sorted(excluded)}.")
    print(f"{len(groups)} distinct alert(s) after de-duping. Triaging with {cfg['ollama_model']} ...")

    reports_dir = HERE / "triage-reports"
    reports_dir.mkdir(exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M")
    out_path = reports_dir / f"triage-{stamp}.md"

    total_raw = sum(g["count"] for g in groups)
    parts = [
        "# Wazuh AI Triage Report",
        "",
        f"- Generated: {dt.datetime.now().isoformat(timespec='seconds')}",
        f"- Model: {cfg['ollama_model']} (local, via Ollama)",
        f"- Scope: rule level >= {args.min_level}, last {args.hours}h",
        f"- Distinct alerts: {len(groups)} (from {total_raw} raw alerts after de-duping)",
    ]
    if excluded:
        parts.append(f"- Excluded rules: {', '.join(sorted(excluded))}")
    parts += ["", "---", ""]

    if not groups:
        parts.append("_No alerts matched. Try a wider window with `--hours` or a lower `--min-level`._")

    for i, g in enumerate(groups, 1):
        f = g["fields"]
        alert_text = digest(f)
        # For a collapsed file-drop storm, hand the model the summary, not one file.
        if g["filedrop"] and g["count"] > 1:
            sample = ", ".join(g["samples"])
            more = f" (+{g['count'] - len(g['samples'])} more)" if g["count"] > len(g["samples"]) else ""
            alert_text += (
                f"\nNOTE: this rule fired {g['count']} times for different files dropped "
                f"by the same process. Sample files: {sample}{more}"
            )
        occ = ""
        if g["count"] > 1:
            occ = f"  \n_Occurred {g['count']} times between {g['first']} and {g['last']}._"
            if g["filedrop"]:
                occ += f"  \n_Sample files: {', '.join(g['samples'])}._"
        header = f"## Alert {i}: rule {f['rule_id']} (level {f['level']}) ×{g['count']}"
        print(f"  [{i}/{len(groups)}] rule {f['rule_id']} (x{g['count']}) ...")
        assessment = ask_ollama(cfg, prompt_template, alert_text)
        parts += [
            header, "", "```", alert_text, "```", occ, "",
            "**AI assessment:**", "", assessment, "", "---", "",
        ]

    out_path.write_text("\n".join(parts))
    print(f"\nReport written to: {out_path}")


if __name__ == "__main__":
    main()
