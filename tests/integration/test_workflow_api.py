"""Replay -> detections -> incidents -> triage -> report -> audit (spec E2E at API level)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.conftest import wait_for, wait_replay


def run_replay(client: Any, scenario: str = "full-demo", seed: int = 42) -> dict[str, Any]:
    resp = client.post("/api/v1/replay/start", json={"scenario": scenario, "seed": seed, "speed": 100})
    assert resp.status_code == 202, resp.text
    return wait_replay(client)


def incidents(client: Any, **params: Any) -> list[dict[str, Any]]:
    return client.get("/api/v1/incidents", params=params).json()["items"]


def test_full_demo_replay_produces_golden_incidents(authed: Any) -> None:
    run = run_replay(authed)
    assert run["status"] == "completed" and run["events_emitted"] == run["events_total"] == 401
    items = incidents(authed)
    assert [(i["severity"], i["risk_score"], i["rule_ids"]) for i in items] == [
        ("critical", 100, ["ST-R001", "ST-R002", "ST-R003"]),
        ("high", 70, ["ST-R001"]),
        ("medium", 63, ["ST-R004"]),
    ]
    assert all(i["is_demo"] and i["status"] == "open" for i in items)
    # Distinct evidence events per incident (golden: R001 sofia 8 events, R004 burst 31 events).
    assert [i["event_count"] for i in items[1:]] == [8, 31]
    assert 8 <= items[0]["event_count"] <= 8 + 6 + 2
    stats = authed.get("/api/v1/stats/overview").json()
    assert stats["totals"]["events"] == 401 and stats["totals"]["active_incidents"] == 3
    assert stats["totals"]["critical_high_active"] == 2
    assert sum(s["events"] for s in stats["series"]) == 401
    assert {r["rule_id"] for r in stats["detections_by_rule"]} == {"ST-R001", "ST-R002", "ST-R003", "ST-R004"}


def test_replay_is_idempotent(authed: Any) -> None:
    run_replay(authed)
    run_replay(authed)
    stats = authed.get("/api/v1/stats/overview").json()["totals"]
    assert stats["events"] == 401 and stats["detections"] == 5
    assert len(incidents(authed)) == 3


def test_baseline_scenario_has_no_detections(authed: Any) -> None:
    run_replay(authed, "baseline")
    assert authed.get("/api/v1/detections").json()["total"] == 0


def test_concurrent_replay_conflict_pause_resume_stop(authed: Any) -> None:
    assert authed.post("/api/v1/replay/start", json={"scenario": "baseline", "speed": 0.1}).status_code == 202
    assert authed.post("/api/v1/replay/start", json={"scenario": "baseline"}).status_code == 409
    assert authed.post("/api/v1/replay/pause").json()["status"] == "paused"
    assert authed.get("/api/v1/replay").json()["current"]["status"] == "paused"
    assert authed.post("/api/v1/replay/resume").json()["status"] == "running"
    assert authed.post("/api/v1/replay/stop").status_code == 202
    final = wait_replay(authed)
    assert final["status"] == "stopped" and final["events_emitted"] < final["events_total"]
    assert authed.post("/api/v1/replay/stop").status_code == 409


def test_incident_detail_has_evidence_explanations_and_timeline(authed: Any) -> None:
    run_replay(authed)
    top = incidents(authed)[0]
    detail = authed.get(f"/api/v1/incidents/{top['id']}").json()
    assert detail["allowed_transitions"] == ["acknowledged"]
    assert detail["actors"] == ["liam.chen"] and "203.0.113.66" in detail["ips"]
    for det in detail["detections"]:
        assert det["rule_version"] == 1 and det["evidence"] and det["evidence_count"] == len(det["evidence"])
        assert det["explanation"]["thresholds"] and det["score_breakdown"]["components"]
        assert det["score_breakdown"]["severity_reason"]
    bf = next(d for d in detail["detections"] if d["rule_id"] == "ST-R001")
    assert len(bf["evidence"]) == 8 and all(e["kind"] == "auth.failure" for e in bf["evidence"])
    kinds = {t["type"] for t in detail["timeline"]}
    assert kinds == {"event", "detection", "action"}
    times = [t["at"] for t in detail["timeline"]]
    assert times == sorted(times)
    assert detail["score_breakdown"]["total"] == 100


def triage(client: Any, inc_id: str, **body: Any) -> Any:
    version = client.get(f"/api/v1/incidents/{inc_id}").json()["version"]
    return client.patch(f"/api/v1/incidents/{inc_id}", json={"version": version, **body})


def test_incident_lifecycle_with_audit_trail(authed: Any) -> None:
    run_replay(authed, "process-burst")
    inc_id = incidents(authed)[0]["id"]
    assert triage(authed, inc_id, status="investigating").status_code == 422  # must acknowledge first
    r = triage(authed, inc_id, status="acknowledged", assignee="Analyst.One")
    assert r.status_code == 200 and r.json()["status"] == "acknowledged" and r.json()["assignee"] == "analyst.one"
    assert triage(authed, inc_id, status="investigating", note="Reviewing process tree").status_code == 200
    assert triage(authed, inc_id, status="resolved").status_code == 422  # needs resolution + note
    assert triage(authed, inc_id, status="resolved", resolution="true_positive").status_code == 422
    r = triage(authed, inc_id, status="resolved", resolution="true_positive", note="Confirmed scripted discovery")
    assert r.status_code == 200 and r.json()["resolution"] == "true_positive"
    assert triage(authed, inc_id, assignee="someone.else").status_code == 422  # resolved: reopen first
    assert triage(authed, inc_id, status="reopened").status_code == 422  # needs a note
    r = triage(authed, inc_id, status="reopened", note="New evidence")
    assert r.status_code == 200 and r.json()["resolution"] is None
    assert triage(authed, inc_id, status="investigating").status_code == 200
    r = triage(authed, inc_id, note="Analyst note <b>not html</b>")
    actions = [(a["action"], a["from_status"], a["to_status"]) for a in r.json()["actions"]]
    assert actions == [
        ("created", None, "open"),
        ("status_changed", "open", "acknowledged"),
        ("assigned", None, None),
        ("status_changed", "acknowledged", "investigating"),
        ("status_changed", "investigating", "resolved"),
        ("status_changed", "resolved", "reopened"),
        ("status_changed", "reopened", "investigating"),
        ("note", None, None),
    ]
    audit = [a["action"] for a in authed.get("/api/v1/audit", params={"action": "incident.updated"}).json()["items"]]
    assert len(audit) == 6


def test_optimistic_version_conflict(authed: Any) -> None:
    run_replay(authed, "process-burst")
    inc = incidents(authed)[0]
    ok = authed.patch(f"/api/v1/incidents/{inc['id']}", json={"version": inc["version"], "status": "acknowledged"})
    assert ok.status_code == 200
    stale = authed.patch(f"/api/v1/incidents/{inc['id']}", json={"version": inc["version"], "note": "late"})
    assert stale.status_code == 409 and stale.json()["error"]["current_version"] == inc["version"] + 1


@pytest.mark.parametrize(
    "body",
    [
        {"version": 1, "severity": "low"},
        {"version": 1, "title": "pwned"},
        {"version": 1, "risk_score": 0},
        {"version": 1, "id": "00000000-0000-0000-0000-000000000000"},
        {"version": 1, "assignee": "bad name with spaces"},
        {"version": 1, "status": "deleted"},
        {"version": 1},
    ],
)
def test_mass_assignment_and_invalid_patches_rejected(authed: Any, body: dict[str, Any]) -> None:
    run_replay(authed, "process-burst")
    inc = incidents(authed)[0]
    resp = authed.patch(f"/api/v1/incidents/{inc['id']}", json=body)
    assert resp.status_code in (400, 422)
    after = authed.get(f"/api/v1/incidents/{inc['id']}").json()
    assert after["severity"] == inc["severity"] and after["title"] == inc["title"]


def test_unknown_incident_is_404(authed: Any) -> None:
    assert authed.get("/api/v1/incidents/00000000-0000-0000-0000-000000000000").status_code == 404
    assert authed.get("/api/v1/incidents/not-a-uuid").status_code == 400


def test_incident_filters_and_search(authed: Any) -> None:
    run_replay(authed)
    assert len(incidents(authed, severity="critical")) == 1
    assert len(incidents(authed, severity=["high", "medium"])) == 2
    assert len(incidents(authed, status="resolved")) == 0
    assert [i["rule_ids"] for i in incidents(authed, q="ws-lab-07")] == [["ST-R004"]]
    assert len(incidents(authed, q="sofia")) == 1
    assert [i["risk_score"] for i in incidents(authed, sort="risk")] == [100, 70, 63]
    assert authed.get("/api/v1/incidents", params={"limit": 500}).status_code == 400


def test_reports_are_masked_by_default_and_escape_content(authed: Any) -> None:
    run_replay(authed, "credential-attack")
    inc_id = incidents(authed)[0]["id"]
    assert triage(authed, inc_id, status="acknowledged", assignee="analyst.one").status_code == 200
    md = authed.get(f"/api/v1/incidents/{inc_id}/report", params={"format": "md"})
    assert "analyst.one" not in md.text  # assignee is an identifier too
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert "attachment" in md.headers["content-disposition"]
    assert "liam.chen" not in md.text and "203.0.113.66" not in md.text and "203.0.113.x" in md.text
    assert "ST-R002" in md.text and "Why this severity" in md.text
    assert "<" not in md.text  # evidence can never inject raw HTML (it is entity-encoded)
    js = authed.get(f"/api/v1/incidents/{inc_id}/report", params={"format": "json"}).json()
    assert js["masked"] is True and js["data_origin"] == "synthetic demonstration data"
    assert len(js["detections"]) == 3 and all(d["evidence"] for d in js["detections"])
    assert "liam.chen" not in json.dumps(js)
    raw = authed.get(f"/api/v1/incidents/{inc_id}/report", params={"format": "json", "mask": "false"}).json()
    assert raw["incident"]["actors"] == ["liam.chen"]
    exports = authed.get("/api/v1/audit", params={"action": "report.exported"}).json()["items"]
    assert {e["details"]["masked"] for e in exports} == {True, False}


def test_rules_listing_update_and_dry_run(authed: Any) -> None:
    rules = authed.get("/api/v1/rules").json()
    assert [r["id"] for r in rules] == ["ST-R001", "ST-R002", "ST-R003", "ST-R004", "ST-R005"]
    assert next(r for r in rules if r["id"] == "ST-R005")["enabled"] is False
    r1 = next(r for r in rules if r["id"] == "ST-R001")
    bad = authed.put("/api/v1/rules/ST-R001", json={"version": 1, "config": {"threshold": 1}})
    assert bad.status_code == 422 and bad.json()["error"]["fields"][0]["field"] == "config.threshold"
    assert authed.put("/api/v1/rules/ST-R001", json={"version": 1, "config": {"evil": 1}}).status_code == 422
    assert (
        authed.put("/api/v1/rules/ST-R001", json={"version": 1, "config": {"threshold": "8; DROP"}}).status_code == 400
    )
    ok = authed.put(
        "/api/v1/rules/ST-R001", json={"version": r1["version"], "config": {"threshold": 10}, "note": "reduce noise"}
    )
    assert ok.status_code == 200 and ok.json()["version"] == 2 and ok.json()["config"]["threshold"] == 10
    assert [rev["version"] for rev in ok.json()["revisions"]] == [2, 1]
    stale = authed.put("/api/v1/rules/ST-R001", json={"version": 1, "enabled": False})
    assert stale.status_code == 409
    dry = authed.post("/api/v1/rules/ST-R001/dry-run", json={"config": {"threshold": 12}}).json()
    assert dry["events_evaluated"] == 401 and len(dry["detections"]) == 1  # only liam.chen reaches 12 failures
    dry8 = authed.post("/api/v1/rules/ST-R001/dry-run", json={"config": {"threshold": 8}}).json()
    assert len(dry8["detections"]) == 2 and "nothing was stored" in dry8["note"]
    assert authed.get("/api/v1/detections").json()["total"] == 0
    assert authed.get("/api/v1/rules/ST-R999").status_code == 404
    audit = authed.get("/api/v1/audit", params={"action": "rule.updated"}).json()["items"]
    assert audit[0]["details"]["config"]["threshold"] == 10


def test_disabled_rule_does_not_fire_and_records_rule_version(authed: Any) -> None:
    rules = {r["id"]: r for r in authed.get("/api/v1/rules").json()}
    authed.put("/api/v1/rules/ST-R004", json={"version": rules["ST-R004"]["version"], "enabled": False})
    authed.put("/api/v1/rules/ST-R001", json={"version": rules["ST-R001"]["version"], "severity": "critical"})
    run_replay(authed)
    dets = authed.get("/api/v1/detections").json()["items"]
    assert "ST-R004" not in {d["rule_id"] for d in dets}
    assert all(d["rule_version"] == 2 for d in dets if d["rule_id"] == "ST-R001")
    assert all(d["severity"] == "critical" for d in dets if d["rule_id"] == "ST-R001")


def test_purge_requires_typed_confirmation_and_is_audited(authed: Any) -> None:
    run_replay(authed)
    resp = authed.post("/api/v1/data/purge", json={"scope": "demo", "confirm": "yes"})
    assert resp.status_code == 422
    ok = authed.post("/api/v1/data/purge", json={"scope": "demo", "confirm": "PURGE DEMO"}).json()
    assert ok["events_deleted"] == 401 and ok["incidents_deleted"] == 3 and ok["detections_deleted"] == 5
    assert authed.get("/api/v1/stats/overview").json()["totals"]["events"] == 0
    purges = authed.get("/api/v1/audit", params={"action": "data.purged"}).json()["items"]
    assert purges[0]["details"]["events_deleted"] == 401
    run_replay(authed)  # demo can be replayed again after reset
    assert len(incidents(authed)) == 3


def test_sse_stream_announces_new_incidents(authed: Any) -> None:
    def collect() -> list[dict[str, Any]]:
        out = []
        with authed.stream("GET", "/api/v1/stream", params={"cursor": 0}) as resp:
            assert resp.status_code == 200
            assert resp.headers["content-type"].startswith("text/event-stream")
            for line in resp.iter_lines():
                if line.startswith("data: "):
                    out.append(json.loads(line[6:]))
                if any(e["type"] == "incident.created" for e in out):
                    break
        return out

    run_replay(authed, "process-burst")
    events = collect()
    types = {e["type"] for e in events}
    assert {"incident.created", "detection.created", "ingest.batch"} <= types
    first = events[0]
    assert set(first) == {"id", "type", "occurred_at", "resource_id", "payload"}


def test_sse_resync_when_cursor_expired(authed: Any) -> None:
    with authed.stream("GET", "/api/v1/stream", headers={"Last-Event-ID": "999999"}) as resp:
        for line in resp.iter_lines():
            if line.startswith("data: "):
                assert json.loads(line[6:])["type"] == "stream.resync"
                break


def test_event_detail_shows_raw_and_linked_detections(authed: Any) -> None:
    run_replay(authed, "process-burst")
    det = authed.get("/api/v1/detections").json()["items"][0]
    detail = authed.get(f"/api/v1/detections/{det['id']}").json()
    ev = authed.get(f"/api/v1/events/{detail['evidence'][0]['id']}").json()
    assert det["id"] in ev["detection_ids"] and ev["raw"]["kind"] == "process.start"
    wait_for(lambda: authed.get("/api/v1/system").json()["runtime"]["batches_processed"] > 0)


def test_sse_connection_cap(authed: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = authed.app.state.runtime
    monkeypatch.setattr(runtime.settings, "max_sse_clients", 1)
    monkeypatch.setattr(runtime, "sse_clients", 1)
    resp = authed.get("/api/v1/stream")
    assert resp.status_code == 503 and resp.headers["retry-after"] == "10"


def test_replay_respects_demo_mode_and_storage_cap(authed: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = authed.app.state.runtime.settings
    body = {"scenario": "baseline", "seed": 1, "speed": 10}
    monkeypatch.setattr(settings, "demo_mode", False)
    resp = authed.post("/api/v1/replay/start", json=body)
    assert resp.status_code == 403 and "DEMO_MODE" in resp.json()["error"]["message"]
    monkeypatch.setattr(settings, "demo_mode", True)
    monkeypatch.setattr(settings, "max_stored_events", 0)
    resp = authed.post("/api/v1/replay/start", json=body)
    assert resp.status_code == 503 and "storage limit" in resp.json()["error"]["message"]


def test_search_treats_sql_wildcards_literally(authed: Any) -> None:
    run_replay(authed, "process-burst")
    assert incidents(authed, q="burst")
    for wildcard in ("%", "_", "%%", "\\"):
        assert incidents(authed, q=wildcard) == [], wildcard
        assert authed.get("/api/v1/events", params={"q": wildcard}).json()["items"] == [], wildcard
