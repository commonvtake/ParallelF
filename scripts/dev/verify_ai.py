#!/usr/bin/env python3
"""End-to-end check of the ParallelF AI Investigator.

    make verify-ai

Run after `make verify-netguard`, which leaves an incident with a real port
scan from a VPN device. This investigates that incident, checks that the
report is validated and that every claim cites evidence the investigator
retrieved, shows that pf-aid's own identity can only read, approves the
report onto the incident, and verifies the audit chain. Without
PF_ANTHROPIC_API_KEY the offline investigator runs. Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_vpn as v

READ_ONLY_TOOLS = {
    "get_incident",
    "get_alert",
    "list_alerts",
    "query_events",
    "get_asset",
    "get_workload",
}


def service_token() -> str:
    secret = os.environ.get("PF_AID_CLIENT_SECRET")
    if not secret:
        v.fail("PF_AID_CLIENT_SECRET is not set; run through make, which loads .env")
    form = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "client_id": "parallelf-aid", "client_secret": secret}
    ).encode()
    url = f"{v.KEYCLOAK}/realms/parallelf/protocol/openid-connect/token"
    with urllib.request.urlopen(url, form, timeout=10) as r:
        return str(json.load(r)["access_token"])


def as_service(method: str, path: str, token: str, body: Any = None) -> int:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(v.GATEWAY + path, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return int(r.status)
    except urllib.error.HTTPError as e:
        return int(e.code)


def main() -> None:
    print("Prerequisites")
    info = v.expect("GET", "/api/v1/ai/info", 200)
    engine = info["capabilities"][0]["description"]
    v.ok(f"pf-aid answers; {engine}")
    incidents = v.expect("GET", "/api/v1/network/incidents?limit=50", 200)["items"]
    candidates = [
        i for i in incidents if i["title"].startswith("Scan from VPN device") and i["alert_count"]
    ]
    if not candidates:
        v.fail("no incident from make verify-netguard; run it first")
    incident = candidates[0]
    detail = v.expect("GET", f"/api/v1/network/incidents/{incident['id']}", 200)
    alert_ids = {f"alert:{a['id']}" for a in detail["alerts"]}
    v.ok(f'incident "{incident["title"]}" with {len(alert_ids)} alerts')

    print("Investigation")
    inv = v.expect("POST", "/api/v1/ai/investigations", 202, {"incident_id": incident["id"]})
    start = time.monotonic()
    while inv["status"] in ("queued", "running") and time.monotonic() - start < 180:
        time.sleep(1)
        inv = v.expect("GET", f"/api/v1/ai/investigations/{inv['id']}", 200)
    took = time.monotonic() - start
    if inv["status"] != "validated":
        v.fail(f"investigation ended {inv['status']}: {inv.get('error')} {inv.get('validation')}")
    report, steps = inv["report"], inv["steps"]
    v.ok(
        f"validated after {took:.1f}s: {len(report['claims'])} claims, "
        f"{inv['validation']['cited']} citations, "
        f"0 validation problems"
    )
    tools = [s["name"] for s in steps if s["kind"] == "tool"]
    if tools[0] != "get_incident" or not set(tools) <= READ_ONLY_TOOLS:
        v.fail(f"unexpected tool sequence {tools}")
    if any(len(s["output_sha256"]) != 64 for s in steps if s["kind"] == "tool"):
        v.fail("a tool step has no output digest")
    v.ok(
        f"{len(tools)} read-only tool calls ({', '.join(dict.fromkeys(tools))}), each output's "
        f"sha256 recorded"
    )
    cited = {ref for c in report["claims"] for ref in c["evidence"]}
    if not alert_ids <= cited:
        v.fail(f"the report does not cite every alert: {alert_ids - cited}")
    devices = {
        a for c in report["claims"] for a in c["entities"]["assets"] if a.startswith("device:")
    }
    if not devices:
        v.fail("no claim attributes the scan to a VPN device")
    v.ok(f"every alert cited; the scan is attributed to {sorted(devices)[0]}")
    v.ok(
        f"severity {report['severity_assessment']}, confidence {report['confidence']}, "
        f"{len(report['hypotheses'])} hypotheses, {len(report['recommended_actions'])} actions "
        f"for a human"
    )

    print("Read-only identity")
    token = service_token()
    reads = as_service("GET", f"/api/v1/network/incidents/{incident['id']}", token)
    note = as_service("PATCH", f"/api/v1/network/incidents/{incident['id']}", token, {"note": "x"})
    create = as_service(
        "POST", "/api/v1/network/incidents", token, {"title": "nope", "severity": "low"}
    )
    triage = as_service(
        "POST",
        f"/api/v1/network/alerts/{detail['alerts'][0]['id']}/status",
        token,
        {"status": "closed", "reason": "nope"},
    )
    if (reads, note, create, triage) != (200, 403, 403, 403):
        v.fail(f"service account: read {reads}, note {note}, create {create}, triage {triage}")
    v.ok("pf-aid's service account reads the incident (200) and is refused every write (403)")

    print("Approval")
    approved = v.expect(
        "POST",
        f"/api/v1/ai/investigations/{inv['id']}/approve",
        200,
        {"note": "Confirmed by make verify-ai."},
    )
    timeline = v.expect("GET", f"/api/v1/network/incidents/{incident['id']}", 200)["timeline"]
    if not any(f"AI investigation {inv['id']}" in t["body"] for t in timeline):
        v.fail("the approved report is not on the incident's timeline")
    code, _ = v.call("POST", f"/api/v1/ai/investigations/{inv['id']}/approve", {})
    if code != 409:
        v.fail(f"approving twice must answer 409, got {code}")
    v.ok(
        f"approved by {approved['approval']['by_name']}; the summary is on the incident's "
        f"timeline; "
        "a second approval is refused"
    )

    print("Audit")
    a = v.expect("GET", "/api/v1/ai/audit/verify", 200)
    if not a["valid"]:
        v.fail(f"audit chain broken at {a.get('first_invalid_seq')}")
    v.ok(f"audit chain of {a['entries']} entries verifies")
    print(f"\n{v.passed} passed, 0 failed")


if __name__ == "__main__":
    main()
