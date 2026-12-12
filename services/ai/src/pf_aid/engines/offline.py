"""The offline investigator: a fixed, rule-based plan over the same read-only tools.

It needs no model provider, so every ParallelF installation can investigate,
and CI exercises the whole path (tools, step log, validator, approval) with
deterministic results. Its reports say they were produced without a language
model. Every sentence it writes is built from a record it retrieved, and
cites it.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from pf_aid.engines import EngineError
from pf_aid.evidence import Evidence
from pf_aid.report import (
    Action,
    Claim,
    Entities,
    Hypothesis,
    Level,
    Report,
    Subsystem,
    TimelineEntry,
)
from pf_aid.session import Session

SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_ALERTS = 5
MAX_SOURCES = 3
MAX_WORKLOADS = 3

LABELS = {
    "ng.port_scan": "Port scan",
    "ng.new_device": "New device",
    "ng.lab_egress_attempt": "Lab egress attempt",
    "ng.dns_anomaly": "DNS anomaly",
    "suricata.passthrough": "Suricata signature",
}
KINDS = {
    "workload": "Cloud workload",
    "vpn_device": "VPN device",
    "network_gateway": "network gateway",
    "infrastructure": "platform address",
}

# detector -> (hypothesis, confidence, subsystem, recommended action)
PLAYBOOK: dict[str, tuple[str, Level, Subsystem, str]] = {
    "ng.port_scan": (
        "{src} was mapping services on {dst}: reconnaissance, or a misconfigured client or "
        "monitoring job.",
        "medium",
        "vpn",
        "Ask the owner of {src} whether the scan was authorised; if it was not, deactivate or "
        "revoke the device "
        "or stop the workload.",
    ),
    "ng.lab_egress_attempt": (
        "Something in a lab network at {src} tried to reach {dst}, outside the lab. The deny-all "
        "rules held "
        "if no reply was seen; check whether it was the isolation self-test.",
        "medium",
        "lab",
        "Compare with the lab environment's isolation self-test; if it is not the probe, destroy "
        "the environment "
        "and review what ran in it.",
    ),
    "ng.new_device": (
        "{src} is an address NetGuard had not seen before on a ParallelF network.",
        "low",
        "netguard",
        "Confirm that {src} belongs to a known workload or device; attribute or remove it.",
    ),
    "ng.dns_anomaly": (
        "{src} sent DNS queries with unusual names: possible tunnelling or a misbehaving resolver "
        "client.",
        "low",
        "netguard",
        "Review the DNS queries from {src} and the process that sent them.",
    ),
    "suricata.passthrough": (
        "Traffic from {src} to {dst} matched a Suricata signature ({rule}).",
        "medium",
        "netguard",
        "Read the signature's reference and the matched events, then decide whether {src} needs "
        "isolating.",
    ),
}


def _sev(value: object) -> int:
    return SEVERITIES.index(value) if value in SEVERITIES else 0


def _fmt(template: str, alert: dict[str, Any]) -> str:
    return template.format(
        src=alert.get("src_ip") or "an unknown source",
        dst=alert.get("dst_ip") or "an unknown destination",
        rule=alert.get("rule_id") or "unknown rule",
    )


class OfflineEngine:
    name = "offline"

    async def investigate(self, session: Session) -> Report:
        first = await session.tool("get_incident", {"incident_id": session.incident_id})
        if first.error:
            raise EngineError(f"the incident could not be read: {first.error.message}")
        incident = next(e for e in first.evidence if e.kind == "incident")
        alerts = sorted(
            (e for e in first.evidence if e.kind == "alert"),
            key=lambda e: (-_sev(e.data.get("severity")), e.data.get("first_seen_at", "")),
        )
        examined = alerts[:MAX_ALERTS]

        alert_events: dict[str, list[Evidence]] = {}
        for a in examined:
            result = await session.tool("get_alert", {"alert_id": a.data["id"]})
            alert_events[a.id] = [e for e in result.evidence if e.kind == "event"]
            for e in result.evidence:
                if e.kind == "alert":
                    examined[examined.index(a)] = e  # the fresher record

        sources: list[str] = []
        for a in examined:
            ip = a.data.get("src_ip")
            if ip and ip not in sources:
                sources.append(ip)
        sources = sources[:MAX_SOURCES]

        assets: dict[str, Evidence] = {}
        events: dict[str, list[Evidence]] = {}
        for ip in sources:
            r = await session.tool("get_asset", {"ip": ip})
            if r.evidence:
                assets[ip] = r.evidence[0]
            times = [t for a in examined if a.data.get("src_ip") == ip for t in a.times]
            start = min(times) - timedelta(minutes=5)
            end = min(max(times) + timedelta(minutes=5), start + timedelta(hours=24))
            r = await session.tool(
                "query_events",
                {"ip": ip, "since": start.isoformat(), "until": end.isoformat(), "limit": 50},
            )
            events[ip] = list(r.evidence)

        workloads: dict[str, Evidence] = {}
        for a in examined:
            for p in (a.data.get("source"), a.data.get("destination")):
                if (
                    p
                    and p.get("kind") == "workload"
                    and p.get("entity_id")
                    and len(workloads) < MAX_WORKLOADS
                ):
                    wid = p["entity_id"]
                    if wid not in workloads:
                        r = await session.tool("get_workload", {"workload_id": wid})
                        if r.evidence:
                            workloads[wid] = r.evidence[0]

        return compose(incident, alerts, examined, alert_events, assets, events, workloads)


def compose(
    incident: Evidence,
    alerts: list[Evidence],
    examined: list[Evidence],
    alert_events: dict[str, list[Evidence]],
    assets: dict[str, Evidence],
    events: dict[str, list[Evidence]],
    workloads: dict[str, Evidence],
) -> Report:
    claims: list[Claim] = []
    timeline: list[TimelineEntry] = []
    hypotheses: list[Hypothesis] = []
    actions: list[Action] = []
    gaps: list[str] = [
        "Produced by the offline investigator: fixed rules over the read-only tools, no language "
        "model."
    ]

    def claim(
        text: str,
        evidence: list[str],
        ips: list[str] | None = None,
        ports: list[int] | None = None,
        assets_: list[str] | None = None,
    ) -> str:
        cid = f"c{len(claims) + 1}"
        claims.append(
            Claim(
                id=cid,
                text=text[:1000],
                evidence=evidence,
                entities=Entities(ips=ips or [], ports=ports or [], assets=assets_ or []),
            )
        )
        return cid

    i = incident.data
    claim(
        f'Incident "{i["title"]}" is {i["severity"]} and {i["status"]}, '
        f"with {len(alerts)} linked alert(s).",
        [incident.id],
    )
    if not alerts:
        gaps.append("The incident has no linked alerts, so there is no telemetry to examine.")
    if len(alerts) > len(examined):
        gaps.append(f"Only the {len(examined)} most severe of {len(alerts)} alerts were examined.")

    by_detector: dict[str, list[str]] = {}
    attributed_all = True
    for a in examined:
        d = a.data
        label = LABELS.get(d.get("detector", ""), d.get("detector", "alert"))
        ips = [ip for ip in (d.get("src_ip"), d.get("dst_ip")) if ip]
        route = f" from {d['src_ip']}" if d.get("src_ip") else ""
        route += f" to {d['dst_ip']}" if d.get("dst_ip") else ""
        evs = alert_events.get(a.id, [])[:3]
        cid = claim(
            f'{label} alert "{d.get("title", "")}" ({d.get("severity")}){route}, '
            f"seen {d.get('count', 0)} "
            f"time(s) between {d.get('first_seen_at')} and {d.get('last_seen_at')}.",
            [a.id, *[e.id for e in evs]],
            ips=ips,
        )
        by_detector.setdefault(d.get("detector", ""), []).append(cid)
        if d.get("first_seen_at"):
            timeline.append(
                TimelineEntry(
                    time=d["first_seen_at"],
                    event=f"First {label.lower()}: {d.get('title', '')}"[:500],
                    evidence=[a.id],
                )
            )
        src = d.get("source")
        if src and src.get("kind") in KINDS and src.get("entity_id"):
            entity = {
                "workload": "workload",
                "vpn_device": "device",
                "network_gateway": "network",
            }.get(src["kind"], "entity")
            refs = [a.id]
            if src["kind"] == "workload" and src["entity_id"] in workloads:
                refs.append(workloads[src["entity_id"]].id)
            name = f' "{src["name"]}"' if src.get("name") else ""
            claim(
                f"When the alert was raised, {d.get('src_ip')} belonged to "
                f"{KINDS[src['kind']]}{name}.",
                refs,
                ips=[d["src_ip"]] if d.get("src_ip") else [],
                assets_=[f"{entity}:{src['entity_id']}"],
            )
        elif d.get("src_ip"):
            attributed_all = False
            gaps.append(
                f"{d['src_ip']} was not attributed to a workload, VPN device or gateway when the "
                f"alert fired."
            )

    for ip, asset in assets.items():
        ports = asset.data.get("open_ports") or []
        seen = (
            f"; open ports observed: {', '.join(map(str, ports[:10]))}"
            if ports
            else "; no open ports observed"
        )
        claim(
            f"NetGuard has seen {ip} since {asset.data.get('first_seen_at')} "
            f"({asset.data.get('events', 0)} "
            f"events){seen}.",
            [asset.id],
            ips=[ip],
            ports=ports[:5],
        )

    for ip, evs in events.items():
        if not evs:
            gaps.append(f"No telemetry events involving {ip} were found around the alerts.")
            continue
        kinds = Counter(e.data.get("kind", "?") for e in evs)
        dsts = Counter(
            f"{e.data.get('dst_ip')}:{e.data.get('dst_port')}"
            for e in evs
            if e.data.get("src_ip") == ip and e.data.get("dst_ip")
        )
        top = ", ".join(f"{k} ({n})" for k, n in dsts.most_common(3))
        summary = ", ".join(f"{n} {k}" for k, n in kinds.most_common())
        claim(
            f"Around the alerts, {len(evs)} events involve {ip}: {summary}"
            + (f"; most frequent destinations {top}." if top else "."),
            [e.id for e in evs[:10]],
            ips=[ip],
        )
        for e in sorted(evs, key=lambda x: x.data.get("ts", ""))[:3]:
            d = e.data
            timeline.append(
                TimelineEntry(
                    time=d["ts"],
                    event=f"{d.get('kind')} {d.get('src_ip')}:{d.get('src_port', '')} → "
                    f"{d.get('dst_ip')}:"
                    f"{d.get('dst_port', '')} {d.get('proto', '')}".strip()[:500],
                    evidence=[e.id],
                )
            )

    for detector, cids in by_detector.items():
        alert = next(a.data for a in examined if a.data.get("detector") == detector)
        if detector in PLAYBOOK:
            text, confidence, subsystem, action = PLAYBOOK[detector]
            hypotheses.append(
                Hypothesis(text=_fmt(text, alert), supporting_claims=cids, confidence=confidence)
            )
            actions.append(Action(text=_fmt(action, alert), subsystem=subsystem))

    timeline.sort(key=lambda t: t.time)
    worst = max(examined, key=lambda a: _sev(a.data.get("severity")), default=None)
    severity = worst.data.get("severity") if worst else i.get("severity", "info")
    if severity not in SEVERITIES:
        severity = "info"
    lead = ""
    if worst:
        w = worst.data
        lead = (
            f" The most severe is a {w.get('severity')} "
            f"{LABELS.get(w.get('detector', ''), 'alert').lower()}"
            f" from {w.get('src_ip') or 'an unknown source'}."
        )
    attribution = (
        "Every examined source was attributed."
        if attributed_all and examined
        else "Some sources are unattributed."
    )
    summary = (
        f'Incident "{i["title"]}" links {len(alerts)} alert(s); {len(examined)} examined with '
        f"{sum(len(v) for v in events.values())} surrounding events.{lead} " + attribution
    )
    return Report(
        summary=summary[:1200],
        severity_assessment=severity,  # type: ignore[arg-type]
        confidence="medium" if examined and attributed_all and any(events.values()) else "low",
        timeline=timeline[:50],
        claims=claims[:40],
        hypotheses=hypotheses[:10],
        gaps=gaps[:20],
        recommended_actions=actions[:10],
    )
