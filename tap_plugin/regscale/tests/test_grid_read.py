"""The grid read: its queries parse and resolve on a real grid, and grid-typed values reach the wire as JSON."""

from __future__ import annotations

import datetime as dt
import json

import pytest
from django.contrib.auth.models import Group

from tap_auth import sync
from tap_auth.actors import acting_as
from tap_auth.models import User
from tap_plugin.regscale import payload
from tap_plugin.regscale.payload import build_records, read_grid


@pytest.mark.django_db(databases=["default", "search_readonly"])
def test_queries_resolve_on_a_real_grid():  # req-regscale-payload-1
    """Every field path the two queries name is one Gryphon resolves (an empty grid still checks paths)."""
    sync.sync_auth()
    reader = User.objects.create_user(username="regscale-grid-reader", password="x")
    reader.groups.add(Group.objects.get(name="tap_admin"))
    with acting_as(reader):
        assert read_grid("max") == []


def test_grid_typed_values_serialize(monkeypatch):  # req-regscale-payload-1
    """The grid returns datetimes and string scores; the records are still JSON with an ISO 8601 first_seen_at."""
    import sys
    import types

    seen = dt.datetime(2026, 10, 16, 4, 17, 51, tzinfo=dt.UTC)
    key = {"finding_source": "github_core", "finding_source_key": "k1", "component_ref": "", "owner_kind": "none",
           "owner_ref": "", "container_ref": ""}
    answers = {
        "EVALUATES_EXPOSURE": [{"exposure_id": "x1", "exposure_status": "open", **key}],
        "EXPOSES_COMPLIANCE_FINDING": [{
            "exposure_id": "x1", "entity_id": "e1", "source": "github_core", "source_key": "k1",
            "name": "CVE-2025-0001 pkg 1.0", "summary": "", "description": "", "status": "open", "first_detected_at": seen,
        }],
        "RUNS_IN_CONTAINER": [],
        "OWNED_BY_PROGRAM": [],
        "CONCERNS_COMPLIANCE_VULNERABILITY": [
            {"source": "github_core", "source_key": "k1", "vuln_id": "CVE-2025-0001", "aliases": [], "cvss_score": "7.5"}
        ],
    }

    def rows(query):
        return next(v for edge, v in answers.items() if edge in query)

    monkeypatch.setattr(payload, "_rows", rows)
    fake_evaluations = types.ModuleType("tap_plugin.fedramp_20x_vdr.evaluations")
    fake_evaluations.backed_factors = lambda ids, *, scheme, db_alias: {
        i: {"likely_exploitable": None, "internet_reachable": None, "pain": "N3"} for i in ids
    }
    monkeypatch.setitem(sys.modules, "tap_plugin.fedramp_20x_vdr.evaluations", fake_evaluations)
    records = build_records(read_grid("max"), source="tap", vdr_scheme="max", unscored_severity="medium")
    assert records.unsendable == 0
    record = json.loads(json.dumps(records.records))[0]
    assert record["first_seen_at"] == "2026-10-16T04:17:51+00:00"
    assert record["severity"] == "high"
    assert record["raw_payload"]["severity_basis"] == "cvss"
    assert record["pain_rating"] == 3 and record["likely_exploitable"] is True  # backed PAIN sent; unset LEV is the worst case
    assert record["raw_payload"]["exposure"] == key


def test_an_exposure_without_its_finding_key_is_not_sent(monkeypatch):  # req-regscale-payload-2: no shared empty digest
    import sys
    import types

    def exposure(xid, source_key):
        return {"exposure_id": xid, "exposure_status": "open", "finding_source": "q" if source_key else "",
                "finding_source_key": source_key, "component_ref": "", "owner_kind": "none", "owner_ref": "", "container_ref": ""}

    answers = {
        "EVALUATES_EXPOSURE": [exposure("x1", ""), exposure("x2", ""), exposure("x3", "k3")],
        "EXPOSES_COMPLIANCE_FINDING": [
            {"exposure_id": x, "entity_id": f"e{x}", "source": "q", "source_key": f"k{x}", "name": "", "summary": "",
             "description": "", "status": "open", "first_detected_at": "2026-11-01T00:00:00Z"} for x in ("x1", "x2", "x3")
        ],
        "RUNS_IN_CONTAINER": [], "OWNED_BY_PROGRAM": [], "CONCERNS_COMPLIANCE_VULNERABILITY": [],
    }
    monkeypatch.setattr(payload, "_rows", lambda q: next(v for e, v in answers.items() if e in q))
    fake = types.ModuleType("tap_plugin.fedramp_20x_vdr.evaluations")
    fake.backed_factors = lambda ids, *, scheme, db_alias: {}
    monkeypatch.setitem(sys.modules, "tap_plugin.fedramp_20x_vdr.evaluations", fake)
    assert [f.exposure_key["finding_source_key"] for f in read_grid("max")] == ["k3"]
