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
        assert read_grid("stackarmor") == []


def test_grid_typed_values_serialize(monkeypatch):  # req-regscale-payload-1
    """The grid returns datetimes and string scores; the records are still JSON with an ISO 8601 first_seen_at."""
    import sys
    import types

    seen = dt.datetime(2026, 10, 16, 4, 17, 51, tzinfo=dt.UTC)
    key = {"finding_source": "github_core", "finding_source_key": "k1", "component_ref": "", "owner_kind": "none",
           "owner_ref": "", "container_ref": ""}
    answers = {
        "AS exposure_status": [{"exposure_id": "x1", "exposure_status": "open", **key}],
        "EXPOSES_COMPLIANCE_FINDING": [{
            "exposure_id": "x1", "entity_id": "e1", "source": "github_core", "source_key": "k1",
            "name": "CVE-2025-0001 pkg 1.0", "summary": "", "description": "", "status": "open", "first_detected_at": seen,
        }],
        "RUNS_IN_CONTAINER": [],
        "OWNED_BY_PROGRAM": [],
        "OWNED_BY_HOST": [],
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
    records = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium")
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
        "AS exposure_status": [exposure("x1", ""), exposure("x2", ""), exposure("x3", "k3")],
        "EXPOSES_COMPLIANCE_FINDING": [
            {"exposure_id": x, "entity_id": f"e{x}", "source": "q", "source_key": f"k{x}", "name": "", "summary": "",
             "description": "", "status": "open", "first_detected_at": "2026-11-01T00:00:00Z"} for x in ("x1", "x2", "x3")
        ],
        "RUNS_IN_CONTAINER": [], "OWNED_BY_PROGRAM": [], "OWNED_BY_HOST": [], "CONCERNS_COMPLIANCE_VULNERABILITY": [],
    }
    monkeypatch.setattr(payload, "_rows", lambda q: next(v for e, v in answers.items() if e in q))
    fake = types.ModuleType("tap_plugin.fedramp_20x_vdr.evaluations")
    fake.backed_factors = lambda ids, *, scheme, db_alias: {}
    monkeypatch.setitem(sys.modules, "tap_plugin.fedramp_20x_vdr.evaluations", fake)
    assert [f.exposure_key["finding_source_key"] for f in read_grid("stackarmor")] == ["k3"]


def test_a_host_owned_exposure_is_titled_with_its_host(monkeypatch):  # req-regscale-payload-8
    """A VM finding on two hosts is two records, each titled with its own host (owner_kind `host`, SAV-1)."""
    import sys
    import types

    def exposure(xid, host):
        return {"exposure_id": xid, "exposure_status": "open", "finding_source": "qualys", "finding_source_key": "k1",
                "component_ref": "pkg", "owner_kind": "host", "owner_ref": host, "container_ref": ""}

    answers = {
        "AS exposure_status": [exposure("x1", "h1"), exposure("x2", "h2")],
        "EXPOSES_COMPLIANCE_FINDING": [
            {"exposure_id": x, "entity_id": "e1", "source": "qualys", "source_key": "k1", "name": "CVE-2025-0001 openssl",
             "summary": "", "description": "", "status": "open", "first_detected_at": "2026-11-01T00:00:00Z"}
            for x in ("x1", "x2")
        ],
        "RUNS_IN_CONTAINER": [], "OWNED_BY_PROGRAM": [],
        "OWNED_BY_HOST": [{"exposure_id": "x1", "name": "vm-a"}, {"exposure_id": "x2", "name": "vm-b"}],
        "CONCERNS_COMPLIANCE_VULNERABILITY": [],
    }
    monkeypatch.setattr(payload, "_rows", lambda q: next(v for e, v in answers.items() if e in q))
    fake = types.ModuleType("tap_plugin.fedramp_20x_vdr.evaluations")
    fake.backed_factors = lambda ids, *, scheme, db_alias: {}
    monkeypatch.setitem(sys.modules, "tap_plugin.fedramp_20x_vdr.evaluations", fake)
    records = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium").records
    assert sorted(r["title"] for r in records) == ["CVE-2025-0001 openssl [vm-a]", "CVE-2025-0001 openssl [vm-b]"]
    assert len({r["external_id"] for r in records}) == 2
    assert {r["raw_payload"]["exposure"]["owner_kind"] for r in records} == {"host"}


def test_a_withdrawn_finding_s_time_and_reason_are_read_and_an_open_one_s_are_not(monkeypatch):  # req-regscale-remediation-3
    """The grid's datetime reaches the wire as ISO 8601; a finding that is not withdrawn carries neither value."""
    import sys
    import types

    def exposure(xid, k):
        return {"exposure_id": xid, "exposure_status": "open", "finding_source": "qualys", "finding_source_key": k,
                "component_ref": "", "owner_kind": "none", "owner_ref": "", "container_ref": ""}

    def found(xid, k, status, at, reason):
        return {"exposure_id": xid, "entity_id": f"e-{k}", "source": "qualys", "source_key": k, "name": k, "summary": "",
                "description": "", "status": status, "first_detected_at": "2026-11-01T00:00:00Z", "withdrawn_at": at,
                "withdrawal_reason": reason}

    at = dt.datetime(2026, 12, 10, 8, 0, tzinfo=dt.UTC)
    answers = {
        "AS exposure_status": [exposure("x1", "k1"), exposure("x2", "k2")],
        "EXPOSES_COMPLIANCE_FINDING": [found("x1", "k1", "withdrawn", at, "not_returned"),
                                       found("x2", "k2", "open", at, "stale value")],
        "RUNS_IN_CONTAINER": [], "OWNED_BY_PROGRAM": [], "OWNED_BY_HOST": [], "CONCERNS_COMPLIANCE_VULNERABILITY": [],
    }
    monkeypatch.setattr(payload, "_rows", lambda q: next(v for e, v in answers.items() if e in q))
    fake = types.ModuleType("tap_plugin.fedramp_20x_vdr.evaluations")
    fake.backed_factors = lambda ids, *, scheme, db_alias: {}
    monkeypatch.setitem(sys.modules, "tap_plugin.fedramp_20x_vdr.evaluations", fake)
    by_key = {f.source_key: f for f in read_grid("stackarmor")}
    assert (by_key["k1"].withdrawn_at, by_key["k1"].withdrawal_reason) == ("2026-12-10T08:00:00+00:00", "not_returned")
    assert (by_key["k2"].withdrawn_at, by_key["k2"].withdrawal_reason) == (None, None)
    records = json.loads(json.dumps(build_records(list(by_key.values()), source="tap", vdr_scheme="stackarmor",
                                                  unscored_severity="medium").records))
    assert [r["status"] for r in records] == ["remediated", "open"]



@pytest.mark.parametrize("last", ["open", "resolved"])
def test_every_finding_of_a_source_exposure_is_read(monkeypatch, last):  # req-regscale-payload-9, -10
    """Two binaries' findings on one source exposure: the record is open whichever the grid returns last."""
    import sys
    import types

    key = {"finding_source": "qualys", "finding_source_key": "CVE-2099-0010", "component_ref": "stream", "owner_kind": "host",
           "owner_ref": "h1", "container_ref": ""}

    def found(fid, status, seen):
        return {"exposure_id": "x1", "entity_id": fid, "source": "qualys", "source_key": f"k-{fid}", "name": f"widget {fid}",
                "summary": "", "description": "", "status": status, "first_detected_at": seen}

    rows = {"open": found("e-open", "open", dt.datetime(2026, 11, 2, tzinfo=dt.UTC)),
            "resolved": found("e-fixed", "resolved", dt.datetime(2026, 11, 1, tzinfo=dt.UTC))}
    first = "resolved" if last == "open" else "open"
    answers = {
        "AS exposure_status": [{"exposure_id": "x1", "exposure_status": "open", **key}],
        "EXPOSES_COMPLIANCE_FINDING": [rows[first], rows[last]],
        "RUNS_IN_CONTAINER": [], "OWNED_BY_PROGRAM": [], "OWNED_BY_HOST": [{"exposure_id": "x1", "name": "vm-a"}],
        "CONCERNS_COMPLIANCE_VULNERABILITY": [
            {"source": "qualys", "source_key": "k-e-open", "vuln_id": "CVE-2099-0010", "aliases": [], "cvss_score": "9.8"},
            {"source": "qualys", "source_key": "k-e-fixed", "vuln_id": "CVE-2099-0010", "aliases": [], "cvss_score": "5.0"},
        ],
    }
    monkeypatch.setattr(payload, "_rows", lambda q: next(v for e, v in answers.items() if e in q))
    fake = types.ModuleType("tap_plugin.fedramp_20x_vdr.evaluations")
    fake.backed_factors = lambda ids, *, scheme, db_alias: {}
    monkeypatch.setitem(sys.modules, "tap_plugin.fedramp_20x_vdr.evaluations", fake)
    (record,) = json.loads(json.dumps(build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor",
                                                    unscored_severity="medium").records))
    assert record["status"] == "open"
    assert record["external_id"] == payload.exposure_external_id(key)
    assert record["first_seen_at"] == "2026-11-01T00:00:00+00:00" and record["severity"] == "critical"
    assert record["title"] == "widget e-fixed [vm-a]"
    assert record["raw_payload"]["tap_finding_ids"] == ["e-fixed", "e-open"]

    rows["open"]["status"] = "resolved"
    (closed,) = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium").records
    assert closed["status"] == "remediated" and closed["external_id"] == record["external_id"]


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_withdrawn_finding_is_read_off_a_real_grid_and_sent_remediated():  # req-regscale-remediation-3, -payload-1
    """On a real grid, the finding query reads `withdrawn_at` and `withdrawal_reason` (an empty grid never runs it)."""
    from tap_plugin.fedramp_20x_vdr.tests.grid import evaluation, exposure, finding

    from tap_grid.services import patch_node

    sync.sync_auth()
    reader = User.objects.create_user(username="regscale-withdrawn-reader", password="x")
    reader.groups.add(Group.objects.get(name="tap_admin"))
    found = finding("k1", source="qualys", first_detected_at="2026-11-01T00:00:00Z")
    evaluation(exposure(found), "stackarmor")

    def sent() -> dict:
        with acting_as(reader):
            (record,) = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium").records
        return json.loads(json.dumps(record))

    assert sent()["status"] == "open"
    withdrawn = patch_node(found.pk, {"status": "withdrawn", "withdrawn_at": "2026-12-10T08:00:00Z",
                                      "withdrawal_reason": "target_not_returned"})
    assert withdrawn.success, withdrawn.errors
    record = sent()
    assert record["status"] == "remediated"
    assert record["raw_payload"]["withdrawal"] == {"withdrawn_at": "2026-12-10T08:00:00+00:00", "reason": "target_not_returned"}


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_an_unevaluated_exposure_is_sent_at_the_worst_case():  # req-regscale-payload-1, -payload-5
    """Q200b: every exposure is sent, the one the scheme never evaluated at the worst case, beside the evaluated one."""
    from tap_plugin.fedramp_20x_vdr.tests.grid import evaluation, exposure, finding

    sync.sync_auth()
    reader = User.objects.create_user(username="regscale-unevaluated-reader", password="x")
    reader.groups.add(Group.objects.get(name="tap_admin"))
    evaluation(exposure(finding("k1", source="qualys", first_detected_at="2026-11-01T00:00:00Z")), "stackarmor")
    exposure(finding("k2", source="qualys", first_detected_at="2026-11-01T00:00:00Z"))
    with acting_as(reader):
        records = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium")
    sent = {r["raw_payload"]["exposure"]["finding_source_key"]: json.loads(json.dumps(r)) for r in records.records}
    assert sorted(sent) == ["k1", "k2"]
    unevaluated = sent["k2"]
    assert (unevaluated["likely_exploitable"], unevaluated["internet_reachable"]) == (True, True)
    assert unevaluated["raw_payload"]["factor_basis"] == {
        "likely_exploitable": "worst_case_unset",
        "internet_reachable": "worst_case_unset",
    }
    assert "pain_rating" not in unevaluated


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_reachability_record_is_sent_with_basis_record():  # req-regscale-payload-5
    """A network_reachability record resolving false reaches the wire as false, basis record (fedramp_20x_vdr 0.6.0)."""
    from tap_grid.services import create_edge
    from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding, node

    sync.sync_auth()
    reader = User.objects.create_user(username="regscale-record-reader", password="x")
    reader.groups.add(Group.objects.get(name="tap_admin"))
    x = exposure(finding("k1", source="qualys", first_detected_at="2026-11-01T00:00:00Z"))
    made = node(
        "fedramp_20x_vdr__network_reachability",
        {"analyzer": "person:alice", "analyzer_key": "r1", "reachable": False, "analysis": {"basis": "no listener"},
         "analyzed_at": "2026-11-02T00:00:00+00:00"},
    )  # fmt: skip
    create_edge(made, x, "ANALYZES_EXPOSURE__fedramp_20x_vdr")
    with acting_as(reader):
        (record,) = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium").records
    assert record["internet_reachable"] is False and record["likely_exploitable"] is True
    assert record["raw_payload"]["factor_basis"] == {"likely_exploitable": "worst_case_unset", "internet_reachable": "record"}


def _closure_reader(name: str) -> User:
    """A user holding exactly what the emitter's own actor holds, so the history reads are checked as it runs them."""
    sync.sync_auth()
    reader = User.objects.create_user(username=name, password="x")
    reader.groups.add(Group.objects.get(name=sync.GROUP_EMITTER))
    return reader


def _sent_by_key(reader: User) -> dict[str, dict]:
    with acting_as(reader):
        records = build_records(read_grid("stackarmor"), source="tap", vdr_scheme="stackarmor", unscored_severity="medium")
    return {r["raw_payload"]["exposure"]["component_ref"]: json.loads(json.dumps(r)) for r in records.records}


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_superseded_exposure_is_sent_remediated_naming_its_successor():  # req-regscale-remediation-5
    """fedramp_20x_vdr's rule says the closed exposure was replaced, so its record carries the reason and the successor."""
    from tap_grid.services import create_edge, patch_node
    from tap_plugin.fedramp_20x_vdr.supersession import SUPERSEDED_EDGE
    from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding

    reader = _closure_reader("regscale-superseded-reader")
    found = finding("k1", source="qualys", first_detected_at="2026-11-01T00:00:00Z")
    old = exposure(found, component_ref="pkg:old")
    new = exposure(found, component_ref="pkg:new")
    assert "closure" not in _sent_by_key(reader)["pkg:old"]["raw_payload"]
    assert patch_node(old.pk, {"status": "closed"}).success
    create_edge(old, new, SUPERSEDED_EDGE)
    sent = _sent_by_key(reader)
    assert sent["pkg:old"]["status"] == "remediated"
    assert sent["pkg:old"]["raw_payload"]["closure"] == {"reason": "superseded", "successors": [sent["pkg:new"]["external_id"]]}
    assert sent["pkg:new"]["status"] == "open" and "closure" not in sent["pkg:new"]["raw_payload"]


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_an_exposure_whose_open_finding_lost_its_vulnerability_is_sent_with_that_reason():  # req-regscale-remediation-5
    """The reason is fedramp_20x_vdr's own constant; a closed exposure whose finding was resolved carries no closure."""
    from tap_grid.services import patch_node
    from tap_plugin.fedramp_20x_vdr.supersession import FINDING_UNLINKED
    from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding

    reader = _closure_reader("regscale-unlinked-reader")
    unlinked = exposure(finding("k1", source="qualys", first_detected_at="2026-11-01T00:00:00Z"), component_ref="pkg:unlinked")
    fixed_finding = finding("k2", source="qualys", first_detected_at="2026-11-01T00:00:00Z")
    fixed = exposure(fixed_finding, component_ref="pkg:fixed")
    assert patch_node(fixed_finding.pk, {"status": "resolved"}).success
    for x in (unlinked, fixed):
        assert patch_node(x.pk, {"status": "closed"}).success
    sent = _sent_by_key(reader)
    assert sent["pkg:unlinked"]["status"] == "remediated"
    assert sent["pkg:unlinked"]["raw_payload"]["closure"] == {"reason": FINDING_UNLINKED, "successors": []}
    assert sent["pkg:unlinked"]["raw_payload"]["severity_basis"] == "unscored"
    assert sent["pkg:fixed"]["status"] == "remediated" and "closure" not in sent["pkg:fixed"]["raw_payload"]


def _deleted_finding_world(reader_name: str):
    """One exposure, closed after its only finding was deleted: nothing fixed it, and no finding is left to read."""
    from tap_grid.services import delete_node, patch_node
    from tap_plugin.fedramp_20x_vdr.tests.grid import exposure, finding

    reader = _closure_reader(reader_name)
    kept = exposure(finding("k0", source="qualys", first_detected_at="2026-10-01T00:00:00Z"), component_ref="pkg:kept")
    found = finding("k1", source="qualys", first_detected_at="2026-11-01T00:00:00Z", name="First name")
    gone = exposure(found, component_ref="pkg:gone")
    assert patch_node(found.pk, {"name": "Last name"}).success  # the last version is the one the record is rebuilt from
    assert delete_node(found.pk).success
    assert patch_node(gone.pk, {"status": "closed"}).success
    return reader, kept, found, gone


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_deleted_finding_s_record_is_rebuilt_from_its_last_history_version():  # req-regscale-remediation-6
    """George, Q479 b: one remediated record with the reason, its title, time and identity from history."""
    from tap_plugin.fedramp_20x_vdr.supersession import FINDING_DELETED

    reader, _kept, found, _gone = _deleted_finding_world("regscale-deleted-reader")
    with acting_as(reader):
        findings = read_grid("stackarmor")
    assert findings.unrebuilt == ()
    records = build_records(findings, source="tap", vdr_scheme="stackarmor", unscored_severity="medium")
    sent = {r["raw_payload"]["exposure"]["component_ref"]: json.loads(json.dumps(r)) for r in records.records}
    assert sorted(sent) == ["pkg:gone", "pkg:kept"] and records.unsendable == 0
    record = sent["pkg:gone"]
    assert record["status"] == "remediated"
    assert record["raw_payload"]["closure"] == {"reason": FINDING_DELETED, "successors": []}
    assert record["title"] == "Last name" and record["first_seen_at"] == "2026-11-01T00:00:00+00:00"
    assert record["detection_source"] == "qualys" and record["raw_payload"]["tap_finding_id"] == str(found.pk)
    assert record["raw_payload"]["exposure"]["finding_source_key"] == "k1"
    assert sent["pkg:kept"]["status"] == "open" and "closure" not in sent["pkg:kept"]["raw_payload"]


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
def test_a_deleted_finding_with_no_history_is_named_and_not_sent():  # req-regscale-remediation-6
    """With the finding's history rows lost there is nothing to rebuild from: no record, and the read names the exposure."""
    from tap_plugin.compliance_core.models import ComplianceFinding

    reader, _kept, found, gone = _deleted_finding_world("regscale-lost-history-reader")
    assert ComplianceFinding.history.filter(entity_id=found.pk).delete()[0]
    with acting_as(reader):
        findings = read_grid("stackarmor")
    assert [f.exposure_key["component_ref"] for f in findings] == ["pkg:kept"]
    (named,) = findings.unrebuilt
    assert named["exposure_id"] == str(gone.pk) and named["external_id"].startswith("vdr-exposure:")
