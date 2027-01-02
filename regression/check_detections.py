#!/usr/bin/env python3
"""Detection regression test, part 2: score the run against the Wazuh indexer.

Reads the run manifest written by run_atomics.ps1 and the golden dataset in
expected_detections.json, then asks the Wazuh indexer, for every test, whether each
expected rule fired on the victim agent inside that test's time window.

Outputs a pass/fail table, a dated Markdown report and a JSON result, and exits
with 0 when every test passed, 1 when any failed, and 2 on a setup error. That exit
code makes it usable from a scheduled job or CI.

Expected rules marked "required": false are outcome rules (for example, whether Tamper
Protection blocked a change). They are reported but do not affect the pass/fail result.

A test with a "prevention" entry has a second acceptable outcome. If the atomic could not
start and Defender logged that it detected and stopped a threat during that test, the result
is PREVENTED: the attack never ran, so there was nothing for the detection rule to see. It is
counted separately from a pass, because the detection rule itself was not exercised.

Also checks:
  * False positives: the custom rules must NOT fire on the control laptop during the run.
  * Clock skew: compares each alert's endpoint event time with the manager's timestamp,
    because a drifting clock once hid alerts in this lab.

Standard library only. Connection settings come from environment variables (or a .env
file next to this script, which is git-ignored):

  WAZUH_INDEXER_URL       e.g. https://<WAZUH_SERVER_IP>:9200
  WAZUH_INDEXER_USER
  WAZUH_INDEXER_PASSWORD
  WAZUH_INDEXER_CA        optional path to the indexer's root-ca.pem
  WAZUH_VICTIM_AGENT      Wazuh agent name of the victim laptop
  WAZUH_CONTROL_AGENT     optional, Wazuh agent name of the control laptop
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


# ---------------------------------------------------------------- configuration
def load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE lines, existing environment wins."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Score an Atomic Red Team run against Wazuh alerts.")
    p.add_argument("--manifest", required=True, help="run-*.json written by run_atomics.ps1")
    p.add_argument("--expected", default=str(HERE / "expected_detections.json"))
    p.add_argument("--report-dir", default=str(HERE / "reports"))
    p.add_argument("--pre-slack", type=int, default=60,
                   help="seconds to widen each window before the test started (default 60)")
    p.add_argument("--post-slack", type=int, default=120,
                   help="seconds to widen each window after the test ended (default 120)")
    p.add_argument("--wait", type=int, default=300,
                   help="max seconds to keep polling for alerts still being ingested (default 300)")
    p.add_argument("--poll-interval", type=int, default=20)
    p.add_argument("--index", default="wazuh-alerts-*")
    p.add_argument("--insecure", action="store_true",
                   help="skip TLS verification (lab only; prefer WAZUH_INDEXER_CA)")
    return p.parse_args()


# ---------------------------------------------------------------- time helpers
def parse_ts(value: str) -> datetime:
    """Parse '2026-12-16T21:30:00Z', '...00.123+0000' or '...00.1234567Z' to aware UTC."""
    s = value.strip()
    s = re.sub(r"Z$", "+00:00", s)
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)          # +0000 -> +00:00
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s)  # exactly 6 digits
    return datetime.fromisoformat(s).astimezone(timezone.utc)


def to_millis(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


# ---------------------------------------------------------------- indexer client
class Indexer:
    def __init__(self, url: str, user: str, password: str, ca: str | None, insecure: bool):
        self.url = url.rstrip("/")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}
        if insecure:
            self.ctx = ssl._create_unverified_context()  # noqa: S323 - explicit lab opt-in
        else:
            self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

    def search(self, index: str, body: dict) -> dict:
        req = urllib.request.Request(
            f"{self.url}/{index}/_search",
            data=json.dumps(body).encode(),
            headers=self.headers,
            method="POST",
        )
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as resp:
            return json.load(resp)

    def fetch_rule(self, index: str, agent: str, rule_id: str,
                   start: datetime, end: datetime) -> list[dict]:
        """Return up to 200 matching alerts for one rule on one agent in a window."""
        res = self.search(index, {
            "size": 200, "sort": [{"timestamp": {"order": "asc"}}],
            "_source": ["timestamp", "rule.id", "data.win.system.systemTime", "data.win.eventdata"],
            "query": {"bool": {"filter": [
                {"term": {"agent.name": agent}}, {"term": {"rule.id": rule_id}},
                {"range": {"timestamp": {"gte": to_millis(start), "lte": to_millis(end),
                                         "format": "epoch_millis"}}}]}}})
        return [h["_source"] for h in res["hits"]["hits"]]

    def find_rule(self, index: str, agent: str, rule_id: str,
                  start: datetime, end: datetime) -> tuple[int, dict | None]:
        """Return (hit count, earliest matching alert) for one rule on one agent in a window."""
        body = {
            "size": 1,
            "track_total_hits": True,
            "sort": [{"timestamp": {"order": "asc"}}],
            "_source": ["timestamp", "rule.id", "rule.description", "rule.level",
                        "agent.name", "data.win.system.systemTime"],
            "query": {"bool": {"filter": [
                {"term": {"agent.name": agent}},
                {"term": {"rule.id": rule_id}},
                {"range": {"timestamp": {"gte": to_millis(start), "lte": to_millis(end),
                                         "format": "epoch_millis"}}},
            ]}},
        }
        res = self.search(index, body)
        total = res["hits"]["total"]
        count = total["value"] if isinstance(total, dict) else int(total)
        hits = res["hits"]["hits"]
        return count, (hits[0]["_source"] if hits else None)


def dig(alert: dict, *keys: str) -> str:
    """Nested lookup that returns '' when any level is missing."""
    cur: object = alert
    for k in keys:
        cur = cur.get(k) if isinstance(cur, dict) else None
    return cur if isinstance(cur, str) else ""


def check_prevention(idx: Indexer, index: str, agent: str, rules: dict, window: tuple,
                     started: datetime, before: datetime) -> dict | None:
    """Return the Defender detection that stopped this test, or None.

    Test windows overlap because of the slack, so a block during one test could be credited
    to its neighbour. The detection is therefore matched on the endpoint's own event time,
    which uses the same clock as the manifest, and paired with its action by Detection ID.
    """
    def detection_id(a: dict) -> str:
        return dig(a, "data", "win", "eventdata", "detection ID").lower()

    stopped = {detection_id(a) for a in idx.fetch_rule(index, agent, rules["stopped_rule"], *window)}
    stopped.discard("")
    for a in idx.fetch_rule(index, agent, rules["detected_rule"], *window):
        when = dig(a, "data", "win", "system", "systemTime")
        if when and started <= parse_ts(when) < before and detection_id(a) in stopped:
            return {"threat": dig(a, "data", "win", "eventdata", "threat Name") or "unnamed threat",
                    "detected_utc": when, "rules": [rules["detected_rule"], rules["stopped_rule"]]}
    return None


def find_in_slot(idx: Indexer, index: str, agent: str, rule_id: str, window: tuple,
                 started: datetime, before: datetime) -> tuple[int, dict | None]:
    """Return (hit count, earliest alert) for events that happened during this test.

    The search window has slack for late alerts, so it overlaps the neighbouring tests. Each
    alert is therefore credited by the endpoint's own event time, which uses the same clock as
    the manifest: a test owns the time from its start until the next test starts.
    """
    hits = []
    for a in idx.fetch_rule(index, agent, rule_id, *window):
        when = dig(a, "data", "win", "system", "systemTime")
        if not when or started <= parse_ts(when) < before:
            hits.append(a)
    return len(hits), (hits[0] if hits else None)


def clock_skew_seconds(alert: dict) -> float | None:
    """Manager timestamp minus endpoint event time, in seconds (None if unavailable)."""
    try:
        endpoint = alert["data"]["win"]["system"]["systemTime"]
        return (parse_ts(alert["timestamp"]) - parse_ts(endpoint)).total_seconds()
    except (KeyError, TypeError, ValueError):
        return None


# ---------------------------------------------------------------- main logic
def main() -> int:
    load_dotenv(HERE / ".env")
    args = parse_args()

    missing = [k for k in ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER",
                           "WAZUH_INDEXER_PASSWORD", "WAZUH_VICTIM_AGENT") if not os.environ.get(k)]
    if missing:
        print(f"Missing settings: {', '.join(missing)}. Copy .env.example to .env and fill it in.")
        return 2

    expected = json.loads(Path(args.expected).read_text(encoding="utf-8"))
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8-sig"))
    victim = os.environ["WAZUH_VICTIM_AGENT"]
    control = os.environ.get("WAZUH_CONTROL_AGENT") or None

    idx = Indexer(os.environ["WAZUH_INDEXER_URL"], os.environ["WAZUH_INDEXER_USER"],
                  os.environ["WAZUH_INDEXER_PASSWORD"], os.environ.get("WAZUH_INDEXER_CA"),
                  args.insecure)

    runs = {t["id"]: t for t in manifest["tests"]}
    tests = [t for t in expected["tests"] if t["id"] in runs]
    not_run = [t["id"] for t in expected["tests"] if t["id"] not in runs]

    pre, post = timedelta(seconds=args.pre_slack), timedelta(seconds=args.post_slack)

    # A test owns the time from its own start until the next test starts.
    starts = sorted(parse_ts(r["start_utc"]) for r in manifest["tests"])

    def slot(r: dict) -> tuple[datetime, datetime]:
        began = parse_ts(r["start_utc"])
        later = [s for s in starts if s > began]
        return began, (later[0] if later else parse_ts(r["end_utc"]) + post)

    # Build the list of (test, rule) checks with their windows.
    checks = []
    for t in tests:
        r = runs[t["id"]]
        window = (parse_ts(r["start_utc"]) - pre, parse_ts(r["end_utc"]) + post)
        for rule in t["expected_rules"]:
            checks.append({"test": t, "run": r, "rule": rule, "window": window, "slot": slot(r),
                           "required": rule.get("required", True), "count": 0, "first": None})

    # Tests that could not start and may instead have been prevented by Defender.
    prevented: dict[str, dict] = {}
    blockable = []
    for t in tests:
        r = runs[t["id"]]
        if t.get("prevention") and r["status"] == "error":
            began, before = slot(r)
            blockable.append((t, (began - pre, parse_ts(r["end_utc"]) + post), began, before))

    # Poll until every required check has a hit or we run out of patience (alerts can lag).
    # Optional (outcome) rules are queried on every pass but never keep the poll going.
    deadline = time.monotonic() + args.wait
    try:
        while True:
            for c in [c for c in checks if c["count"] == 0]:
                c["count"], c["first"] = find_in_slot(idx, args.index, victim, c["rule"]["rule_id"],
                                                      c["window"], *c["slot"])
            for t, window, began, before in blockable:
                if t["id"] not in prevented:
                    hit = check_prevention(idx, args.index, victim, t["prevention"], window, began, before)
                    if hit:
                        prevented[t["id"]] = hit
            pending = [c for c in checks if c["count"] == 0 and c["required"]
                       and c["test"]["id"] not in prevented]
            if not pending or time.monotonic() >= deadline:
                break
            print(f"  {len(pending)} rule check(s) still waiting for alerts; "
                  f"retrying in {args.poll_interval}s...")
            time.sleep(args.poll_interval)

        # False-positive check: custom rules on the control laptop during the whole run.
        fp = []
        if control:
            run_window = (parse_ts(manifest["started_utc"]) - pre, parse_ts(manifest["ended_utc"]) + post)
            for rid in expected.get("custom_rule_ids", []):
                n, _ = idx.find_rule(args.index, control, rid, *run_window)
                fp.append({"rule_id": rid, "count": n})
    except urllib.error.HTTPError as e:
        print(f"Indexer returned HTTP {e.code}: {e.read()[:300]!r}")
        return 2
    except (urllib.error.URLError, OSError) as e:
        print(f"Could not reach the indexer: {e}")
        return 2

    # Score per test.
    results = []
    for t in tests:
        tc = [c for c in checks if c["test"] is t]
        passed = all(c["count"] > 0 for c in tc if c["required"])
        block = None if passed else prevented.get(t["id"])
        results.append({
            "outcome": "PASS" if passed else "PREVENTED" if block else "FAIL",
            "prevented_by": block,
            "id": t["id"], "technique": t["technique"], "technique_name": t["technique_name"],
            "detection_type": t["detection_type"], "atomic_status": runs[t["id"]]["status"],
            "passed": passed, "what_it_proves": t["what_it_proves"],
            "rules": [{
                "rule_id": c["rule"]["rule_id"], "description": c["rule"]["description"],
                "required": c["required"], "fired": c["count"] > 0, "hits": c["count"],
                "first_alert_utc": c["first"]["timestamp"] if c["first"] else None,
                "clock_skew_s": clock_skew_seconds(c["first"]) if c["first"] else None,
            } for c in tc],
        })

    skews = [abs(r["clock_skew_s"]) for res in results for r in res["rules"] if r["clock_skew_s"] is not None]
    summary = {
        "run_id": manifest["run_id"],
        "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tests_passed": sum(r["passed"] for r in results),
        "tests_prevented": sum(r["outcome"] == "PREVENTED" for r in results),
        "tests_total": len(results),
        "rules_fired": sum(r["fired"] for res in results for r in res["rules"] if r["required"]),
        "rules_total": sum(r["required"] for res in results for r in res["rules"]),
        "optional_rules_fired": [r["rule_id"] for res in results for r in res["rules"]
                                 if not r["required"] and r["fired"]],
        "not_run": not_run,
        "false_positives": fp,
        "fp_clean": all(f["count"] == 0 for f in fp),
        "max_clock_skew_s": max(skews) if skews else None,
    }
    all_ok = (summary["tests_passed"] + summary["tests_prevented"] == summary["tests_total"]
              and summary["fp_clean"] and not not_run)

    print_console(summary, results, control is not None)
    write_reports(Path(args.report_dir), summary, results, control is not None, all_ok)
    return 0 if all_ok else 1


# ---------------------------------------------------------------- output
def rule_note(r: dict, outcome: str) -> str:
    """Text shown after a rule ID. Empty when a required rule fired.

    "missing" means the attack ran and the rule stayed silent. When Defender prevented the
    attack, the rule had nothing to see, so it is labelled as not exercised instead.
    """
    if not r["required"]:
        return "(optional)" if r["fired"] else "(optional, not seen)"
    if r["fired"]:
        return ""
    return "not exercised (prevented)" if outcome == "PREVENTED" else "(missing)"


def rule_label(r: dict, outcome: str) -> str:
    return f"{r['rule_id']} {rule_note(r, outcome)}".rstrip()


def print_console(summary: dict, results: list, has_control: bool) -> None:
    print()
    print(f"Detection regression run {summary['run_id']}")
    print("-" * 78)
    for res in results:
        mark = res["outcome"]
        rules = ", ".join(rule_label(r, res["outcome"]) for r in res["rules"])
        print(f"  [{mark}] {res['technique']:<10} {res['id']:<34} rules: {rules}")
        if res["outcome"] == "PREVENTED":
            print(f"         Defender stopped it before it ran: {res['prevented_by']['threat']} "
                  f"(rules {', '.join(res['prevented_by']['rules'])})")
    for tid in summary["not_run"]:
        print(f"  [SKIP] {tid} was not in the manifest")
    print("-" * 78)
    print(f"  Score: {summary['tests_passed']}/{summary['tests_total']} tests passed, "
          f"{summary['tests_prevented']} prevented by Defender, "
          f"{summary['rules_fired']}/{summary['rules_total']} expected rules fired")
    if summary["optional_rules_fired"]:
        print(f"  Optional outcome rules seen: {', '.join(summary['optional_rules_fired'])}")
    if has_control:
        status = "clean" if summary["fp_clean"] else "CUSTOM RULES FIRED ON CONTROL"
        print(f"  Control laptop false-positive check: {status}")
    if summary["max_clock_skew_s"] is not None:
        warn = "  (WARNING: check NTP on the Wazuh VM)" if summary["max_clock_skew_s"] > 60 else ""
        print(f"  Max endpoint-to-manager clock skew: {summary['max_clock_skew_s']:.0f}s{warn}")
    print()


def write_reports(report_dir: Path, summary: dict, results: list, has_control: bool, all_ok: bool) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    stem = f"regression-{summary['run_id']}"
    (report_dir / f"{stem}.json").write_text(
        json.dumps({"summary": summary, "results": results}, indent=2), encoding="utf-8")

    lines = [
        f"# Detection regression report: run {summary['run_id']}",
        "",
        f"**Result: {'PASS' if all_ok else 'FAIL'}** · "
        f"{summary['tests_passed']}/{summary['tests_total']} tests passed · "
        f"{summary['tests_prevented']} prevented by Defender · "
        f"{summary['rules_fired']}/{summary['rules_total']} expected rules fired",
        "",
        f"Checked at {summary['checked_at_utc']} (UTC).",
        "",
        "| Result | Technique | Test | Type | Expected rule(s) | Hits | First alert (UTC) |",
        "|---|---|---|---|---|---|---|",
    ]
    for res in results:
        for n, r in enumerate(res["rules"]):
            lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
                {"PASS": "✅ PASS", "PREVENTED": "🛡 PREVENTED", "FAIL": "❌ FAIL"}[res["outcome"]] if n == 0 else "",
                res["technique"] if n == 0 else "",
                res["id"] if n == 0 else "",
                res["detection_type"] if n == 0 else "",
                rule_label(r, res["outcome"]), r["hits"], r["first_alert_utc"] or "-"))
    for tid in summary["not_run"]:
        lines.append(f"| ⏭ SKIP | | {tid} | | not in this run's manifest | | |")
    lines += ["", "## Health checks", ""]
    if has_control:
        if summary["fp_clean"]:
            lines.append("- **False positives:** no custom rule fired on the control laptop during the run.")
        else:
            bad = ", ".join(f"{f['rule_id']} ({f['count']})" for f in summary["false_positives"] if f["count"])
            lines.append(f"- **False positives:** custom rules fired on the control laptop: {bad}.")
    else:
        lines.append("- **False positives:** not checked (WAZUH_CONTROL_AGENT not set).")
    if summary["optional_rules_fired"]:
        lines.append(f"- **Optional outcome rules seen:** {', '.join(summary['optional_rules_fired'])} "
                     "(reported only, not scored).")
    if summary["max_clock_skew_s"] is not None:
        lines.append(f"- **Clock skew:** largest gap between endpoint event time and manager "
                     f"timestamp was {summary['max_clock_skew_s']:.0f}s.")
    lines += ["", "## What each test proves", ""]
    for res in results:
        lines.append(f"- **{res['technique']}, {res['technique_name']}:** {res['what_it_proves']}")
    blocked = [res for res in results if res["outcome"] == "PREVENTED"]
    if blocked:
        lines += ["", "## Prevented by Defender", "",
                  "These attacks never started, so their detection rules were not exercised in this run.", ""]
        for res in blocked:
            b = res["prevented_by"]
            lines.append(f"- `{res['id']}`: Defender detected and stopped `{b['threat']}` "
                         f"(rules {', '.join(b['rules'])}).")
    failed = [res for res in results if res["outcome"] == "FAIL"]
    if failed:
        lines += ["", "## Failures to investigate", ""]
        for res in failed:
            missing = ", ".join(r["rule_id"] for r in res["rules"] if r["required"] and not r["fired"])
            lines.append(f"- `{res['id']}`: rule(s) {missing} did not fire "
                         f"(Atomic run status: {res['atomic_status']}).")
    lines.append("")
    (report_dir / f"{stem}.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Reports written to {report_dir / (stem + '.md')} and .json")


if __name__ == "__main__":
    sys.exit(main())
