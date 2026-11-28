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
    seen = dt.datetime(2026, 10, 16, 4, 17, 51, tzinfo=dt.UTC)
    evaluated = [
        {
            "entity_id": "e1",
            "source": "github_core",
            "source_key": "k1",
            "name": "CVE-2025-0001 pkg 1.0",
            "summary": "",
            "description": "",
            "status": "open",
            "first_detected_at": seen,
            "likely_exploitable": None,
            "internet_reachable": None,
        }
    ]
    vulnerabilities = [
        {"source": "github_core", "source_key": "k1", "vuln_id": "CVE-2025-0001", "aliases": [], "cvss_score": "7.5"}
    ]
    monkeypatch.setattr(payload, "_rows", lambda query: evaluated if "EVALUATES" in query else vulnerabilities)
    records = build_records(read_grid("max"), source="tap", vdr_scheme="max", unscored_severity="medium")
    assert records.unsendable == 0
    record = json.loads(json.dumps(records.records))[0]
    assert record["first_seen_at"] == "2026-10-16T04:17:51+00:00"
    assert record["severity"] == "high"
    assert record["raw_payload"]["severity_basis"] == "cvss"
