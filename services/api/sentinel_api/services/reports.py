"""Incident report export (ST-F08) in Markdown or JSON.

Identifiers are masked by default (threat model: "mask usernames/IPs in
exports by default"). Every interpolated value is escaped for Markdown/HTML
so hostile log content cannot inject links, HTML or formatting into a report.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from sentinel_api.config import VERSION
from sentinel_detector.lifecycle import mask_identifier, mask_ip
from sentinel_detector.scoring import SCORE_DISCLAIMER

# Characters active anywhere inside a CommonMark/GFM line. "(", ")" and "!" only matter
# next to "[" / "]", which are escaped, so links and images cannot form. "@" is escaped so
# GFM cannot autolink e-mail addresses or mailto:/xmpp: values.
_MD_INLINE = re.compile(r"([\\`*_\[\]|~@])")
# No word boundaries: GFM autolinks also start after "_" or a digit ("foo_https://x").
_SCHEME_SEP = re.compile(r"://")
_HTTP = re.compile(r"(?i)(h)tt(ps?)(?=\[:\]//)")
_WWW = re.compile(r"(?i)(www)\.")
# Block markers that only matter when the value starts a line.
_MD_LINE_START = re.compile(r"^(\s*)(\d{1,9})?([-+#>]|(?<=\d)[.)])(?=\s|$)")


def md(value: Any) -> str:
    """Escape untrusted text for safe inline use in Markdown (table cells, list items, headings).

    Raw HTML is neutralised by entity-encoding, newlines are collapsed so a value can
    never start a new block, and every inline-active character is escaped.
    """
    if value is None:
        return "-"
    text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = " ".join(text.split())  # no line breaks: keeps tables and lists intact
    text = _MD_INLINE.sub(r"\\\1", text)
    # Defang URLs (SOC convention) so GFM extended autolinks cannot make hostile links clickable.
    # Runs after escaping: the inserted "[:]" / "[.]" cannot form links without a definition.
    text = _SCHEME_SEP.sub("[:]//", text)
    text = _HTTP.sub(lambda m: f"{m.group(1)}xx{m.group(2)}", text)
    text = _WWW.sub(r"\1[.]", text)
    text = _MD_LINE_START.sub(lambda m: f"{m.group(1)}{m.group(2) or ''}\\{m.group(3)}", text)
    return text


def _fmt_time(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(value)


def _mask_event(ev: dict[str, Any], mask: bool, salt: str) -> dict[str, Any]:
    out = {
        "id": str(ev["id"]),
        "event_time": _fmt_time(ev["event_time"]),
        "kind": ev["kind"],
        "actor": mask_identifier(ev["actor"], salt) if mask else ev["actor"],
        "asset": mask_identifier(ev["asset"], salt) if mask else ev["asset"],
        "ip": mask_ip(ev["ip"]) if mask else ev["ip"],
        "source": ev["source_label"],
        "is_demo": ev["is_demo"],
        "raw_hash": ev["raw_hash"],
    }
    if not mask:
        out["data"] = ev["data"]
    return out


def build_report(incident: dict[str, Any], mask: bool, salt: str = "sentinel") -> dict[str, Any]:
    """Build the report document. ``salt`` keys the pseudonyms; pass a per-install secret."""

    def m_id(value: str | None) -> str | None:
        return mask_identifier(value, salt) if mask else value

    def m_ip(value: str | None) -> str | None:
        return mask_ip(value) if mask else value

    detections = []
    for d in incident["detections"]:
        detections.append(
            {
                "id": str(d["id"]),
                "rule_id": d["rule_id"],
                "rule_name": d["rule_name"],
                "rule_version": d["rule_version"],
                "severity": d["severity"],
                "score": d["score"],
                "confidence": d["confidence"],
                "title": d["title"] if not mask else f"{d['rule_name']} ({d['rule_id']})",
                "rationale": d["description"]
                if not mask
                else "Rationale omitted from masked export (contains identifiers).",
                "thresholds": d["explanation"].get("thresholds", {}),
                "observed": d["explanation"].get("observed", {})
                if not mask
                else {
                    k: v
                    for k, v in d["explanation"].get("observed", {}).items()
                    if isinstance(v, int | float | bool) or v is None
                },
                "score_components": d["score_breakdown"].get("components", []),
                "severity_reason": d["score_breakdown"].get("severity_reason"),
                "window_start": _fmt_time(d["window_start"]),
                "window_end": _fmt_time(d["window_end"]),
                "actor": m_id(d["actor"]),
                "asset": m_id(d["asset"]),
                "ip": m_ip(d["ip"]),
                "evidence": [_mask_event(ev, mask, salt) for ev in d["evidence"]],
            }
        )
    return {
        "report_version": "1.0",
        "generated_at": _fmt_time(datetime.now(UTC)),
        "generator": f"SENTINEL {VERSION}",
        "masked": mask,
        "masking_note": (
            "Actor, asset and IP values are masked with stable pseudonyms; free-text event data is omitted."
            if mask
            else "Unmasked export: contains identifiers. Handle according to your data policy."
        ),
        "data_origin": "synthetic demonstration data" if incident["is_demo"] else "imported authorised telemetry",
        "disclaimer": SCORE_DISCLAIMER,
        "incident": {
            "id": str(incident["id"]),
            "title": incident["title"] if not mask else f"Incident {str(incident['id'])[:8]}",
            "severity": incident["severity"],
            "status": incident["status"],
            "resolution": incident["resolution"],
            "assignee": m_id(incident["assignee"]),
            "risk_score": incident["risk_score"],
            "score_components": incident["score_breakdown"].get("components", []),
            "severity_reason": incident["score_breakdown"].get("severity_reason"),
            "first_seen": _fmt_time(incident["first_seen"]),
            "last_seen": _fmt_time(incident["last_seen"]),
            "actors": [m_id(a) for a in incident["actors"]],
            "assets": [m_id(a) for a in incident["assets"]],
            "ips": [m_ip(i) for i in incident["ips"]],
            "rule_ids": incident["rule_ids"],
        },
        "detections": detections,
        "actions": [
            {
                "at": _fmt_time(a["created_at"]),
                "actor": a["actor"],
                "action": a["action"],
                "from_status": a["from_status"],
                "to_status": a["to_status"],
                "note": a["note"] if not mask else ("[note omitted in masked export]" if a["note"] else None),
            }
            for a in incident["actions"]
        ],
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)


def render_markdown(report: dict[str, Any]) -> str:
    inc = report["incident"]
    lines = [
        f"# Incident report: {md(inc['title'])}",
        "",
        f"> {md(report['data_origin']).capitalize()} · generated {md(report['generated_at'])}"
        f" by {md(report['generator'])}",
        f"> {md(report['masking_note'])}",
        "",
        "## Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Incident ID | `{md(inc['id'])}` |",
        f"| Severity | **{md(inc['severity'].upper())}** |",
        f"| Status | {md(inc['status'])} |",
        f"| Resolution | {md(inc['resolution'])} |",
        f"| Assignee | {md(inc['assignee'])} |",
        f"| Risk score | {md(inc['risk_score'])} / 100 |",
        f"| First seen | {md(inc['first_seen'])} |",
        f"| Last seen | {md(inc['last_seen'])} |",
        f"| Actors | {md(', '.join(a for a in inc['actors'] if a))} |",
        f"| Assets | {md(', '.join(a for a in inc['assets'] if a))} |",
        f"| Source IPs | {md(', '.join(i for i in inc['ips'] if i))} |",
        f"| Rules matched | {md(', '.join(inc['rule_ids']))} |",
        "",
        "### Why this severity",
        "",
        md(inc["severity_reason"]),
        "",
    ]
    for comp in inc["score_components"]:
        lines.append(f"- {md(comp['label'])}: +{md(comp['points'])} — {md(comp['reason'])}")
    lines += ["", f"_{md(report['disclaimer'])}_", "", "## Detections", ""]
    for d in report["detections"]:
        lines += [
            f"### {md(d['rule_id'])} v{md(d['rule_version'])} — {md(d['title'])}",
            "",
            f"- **Severity:** {md(d['severity'])} (score {md(d['score'])}, confidence {md(d['confidence'])})",
            f"- **Window:** {md(d['window_start'])} → {md(d['window_end'])}",
            f"- **Rationale:** {md(d['rationale'])}",
            f"- **Severity reason:** {md(d['severity_reason'])}",
            f"- **Thresholds:** {md(', '.join(f'{k}={v}' for k, v in d['thresholds'].items()))}",
            f"- **Observed:** {md(', '.join(f'{k}={v}' for k, v in d['observed'].items()))}",
            "",
            "| Event time | Kind | Actor | Asset | IP | Raw hash |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for ev in d["evidence"]:
            lines.append(
                f"| {md(ev['event_time'])} | {md(ev['kind'])} | {md(ev['actor'])} | {md(ev['asset'])} | "
                f"{md(ev['ip'])} | `{md(ev['raw_hash'][:16])}` |"
            )
        lines.append("")
    lines += [
        "## Analyst activity (audit trail)",
        "",
        "| Time | Actor | Action | Status | Note |",
        "| --- | --- | --- | --- | --- |",
    ]
    for a in report["actions"]:
        status = f"{a['from_status']} → {a['to_status']}" if a["from_status"] or a["to_status"] else ""
        lines.append(f"| {md(a['at'])} | {md(a['actor'])} | {md(a['action'])} | {md(status)} | {md(a['note'])} |")
    lines += [
        "",
        "---",
        "",
        "Generated by SENTINEL, a defensive local-first detection lab. "
        "Findings are rule-based heuristics, not verified attributions.",
        "",
    ]
    return "\n".join(lines)
