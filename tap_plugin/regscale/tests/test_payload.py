"""req-regscale-payload: the exposure-to-record mapping, as a pure function."""

import pytest

from tap_plugin.regscale.payload import Finding, build_records, exposure_external_id, severity_for_score

SETTINGS = {"source": "tap", "vdr_scheme": "stackarmor", "unscored_severity": "critical"}


def finding(**kw):
    base = dict(
        entity_id="f-1", source="qualys", source_key="QID-1", name="Open SSH", summary="", description="",
        status="open", first_detected_at="2026-11-01T00:00:00Z", likely_exploitable=None,
        internet_reachable=None, vulnerabilities=(),
    )
    base.update(kw)
    base.setdefault("exposure_key", key(base["source"], base["source_key"]))
    return Finding(**base)


def key(source="qualys", source_key="QID-1", container_ref="", owner_kind="none", owner_ref=""):
    return {"finding_source": source, "finding_source_key": source_key, "component_ref": "", "owner_kind": owner_kind,
            "owner_ref": owner_ref, "container_ref": container_ref}


ID1 = exposure_external_id(key())


@pytest.mark.parametrize(
    ("score", "band"),
    [(9.0, "critical"), (8.9, "high"), (7.0, "high"), (6.9, "medium"), (4.0, "medium"), (3.9, "low"), (0.1, "low"), (0.0, "informational")],
)
def test_severity_bands(score, band):  # req-regscale-payload-3
    assert severity_for_score(score) == band


def test_highest_score_decides():  # req-regscale-payload-3
    f = finding(vulnerabilities=({"cvss_score": 5.0}, {"cvss_score": 9.8}))
    assert build_records([f], **SETTINGS).records[0]["severity"] == "critical"


@pytest.mark.parametrize("chosen", ["critical", "medium"])
def test_unscored_from_configuration(chosen):  # req-regscale-payload-4
    rec = build_records([finding()], **{**SETTINGS, "unscored_severity": chosen}).records[0]
    assert rec["severity"] == chosen
    assert rec["raw_payload"]["severity_basis"] == "unscored"


def test_stable_external_id():  # req-regscale-payload-2
    a = build_records([finding()], **SETTINGS).records[0]
    b = build_records([finding(name="Renamed", status="resolved")], **SETTINGS).records[0]
    assert a["external_id"] == b["external_id"] == ID1


def test_unset_factors_are_sent_as_the_worst_case():  # req-regscale-payload-5: Trust Center reads an omitted factor as false
    rec = build_records([finding()], **SETTINGS).records[0]
    assert rec["likely_exploitable"] is True and rec["internet_reachable"] is True
    assert rec["raw_payload"]["factor_basis"] == {"likely_exploitable": "worst_case_unset", "internet_reachable": "worst_case_unset"}
    assert "pain_rating" not in rec  # Trust Center defaults an omitted pain_rating to 5, already the worst case


def test_set_factors_sent():
    rec = build_records([finding(likely_exploitable=False, internet_reachable=True)], **SETTINGS).records[0]
    assert rec["likely_exploitable"] is False and rec["internet_reachable"] is True
    assert rec["raw_payload"]["factor_basis"] == {"likely_exploitable": "record", "internet_reachable": "record"}


def test_no_invented_first_seen():  # req-regscale-payload-6
    out = build_records([finding(), finding(source_key="QID-2", first_detected_at=None)], **SETTINGS)
    assert [r["external_id"] for r in out.records] == [ID1]
    assert out.unsendable == 1 and out.selected == 2


def test_resolved_sent_remediated():  # req-regscale-remediation-1
    rec = build_records([finding(status="resolved")], **SETTINGS).records[0]
    assert rec["status"] == "remediated" and "remediated_at" not in rec


def test_withdrawn_sent_remediated_with_its_time_and_reason():  # req-regscale-remediation-3, George, Q56 option i
    rec = build_records([finding(status="withdrawn", withdrawn_at="2026-12-10T08:00:00+00:00",
                                 withdrawal_reason="target_not_returned")], **SETTINGS).records[0]
    assert rec["status"] == "remediated" and "remediated_at" not in rec
    assert rec["raw_payload"]["withdrawal"] == {"withdrawn_at": "2026-12-10T08:00:00+00:00", "reason": "target_not_returned"}


def test_a_withdrawal_with_no_observed_time_sends_its_reason_and_a_null_time():  # req-regscale-remediation-3
    rec = build_records([finding(status="withdrawn", withdrawal_reason="a producer's own reason")], **SETTINGS).records[0]
    assert rec["status"] == "remediated"
    assert rec["raw_payload"]["withdrawal"] == {"withdrawn_at": None, "reason": "a producer's own reason"}


@pytest.mark.parametrize("status", ["open", "resolved"])
def test_only_a_withdrawn_finding_carries_a_withdrawal(status):  # req-regscale-remediation-3
    rec = build_records([finding(status=status)], **SETTINGS).records[0]
    assert "withdrawal" not in rec["raw_payload"]


def test_cve_ids_sorted_and_deduplicated():
    f = finding(vulnerabilities=({"vuln_id": "CVE-2026-2", "aliases": ["GHSA-x", "CVE-2026-1"]}, {"vuln_id": "CVE-2026-1"}))
    assert build_records([f], **SETTINGS).records[0]["cve_ids"] == ["CVE-2026-1", "CVE-2026-2"]


def test_title_falls_back():
    assert build_records([finding(name="", summary="")], **SETTINGS).records[0]["title"] == ID1


def test_one_record_per_exposure():  # req-regscale-payload-1: never collapsed to one per finding
    a = finding(exposure_key=key(container_ref='{"key":{"name":"web-1"},"type":"c"}', owner_kind="container",
                                 owner_ref='{"key":{"name":"web-1"},"type":"c"}'), place="web-1")
    b = finding(exposure_key=key(container_ref='{"key":{"name":"web-2"},"type":"c"}', owner_kind="container",
                                 owner_ref='{"key":{"name":"web-2"},"type":"c"}'), place="web-2")
    recs = build_records([a, b], **SETTINGS).records
    assert len(recs) == 2 and recs[0]["external_id"] != recs[1]["external_id"]
    assert sorted(r["title"] for r in recs) == ["Open SSH [web-1]", "Open SSH [web-2]"]
    assert recs[0]["raw_payload"]["exposure"]["finding_source_key"] == "QID-1"


def test_external_id_fits_ingest_for_a_long_key():  # req-regscale-payload-2: ingest caps external_id at 255
    rec = build_records([finding(source_key="Q" * 512)], **SETTINGS).records[0]
    assert len(rec["external_id"]) <= 255 and rec["external_id"].startswith("vdr-exposure:")


def test_closed_exposure_sent_remediated():  # req-regscale-remediation-1: the container stopped
    rec = build_records([finding(exposure_status="closed")], **SETTINGS).records[0]
    assert rec["status"] == "remediated"


@pytest.mark.parametrize(("pain", "rating"), [("N5", 5), ("N3", 3), ("N2", 2), ("N0", 0)])
def test_backed_pain_sent_as_rating(pain, rating):  # req-regscale-payload-5: a method's backed PAIN
    assert build_records([finding(pain=pain)], **SETTINGS).records[0]["pain_rating"] == rating


@pytest.mark.parametrize("scheme", ['max" OR 1=1 OR "', "MAX", "", "a" * 65, "max\n"])
def test_read_grid_refuses_a_scheme_outside_the_pattern(scheme):  # req-regscale-payload-1
    from tap_plugin.regscale.payload import read_grid

    with pytest.raises(ValueError, match="is not"):
        read_grid(scheme)


# --- A source exposure: one record for all its findings (fedramp_20x_vdr 0.5.16; George, Q205a) -----------------------


def source_exposure(*members, **kw):
    """An exposure keyed on a source package's stream with one finding per binary, as read_grid hands it over."""
    exposure_key = key(source="qualys", source_key="CVE-2099-0010", owner_kind="host", owner_ref="h1")
    rep = min(members, key=lambda m: (m.first_detected_at is None, m.first_detected_at or "", m.entity_id))
    return finding(**{**rep.__dict__, "exposure_key": exposure_key, "members": tuple(members), **kw})


def member(fid, status="open", detected="2026-11-01T00:00:00Z", **kw):
    return finding(entity_id=fid, source_key=f"QID-{fid}", name=f"widget {fid}", status=status, first_detected_at=detected, **kw)


SOURCE_ID = exposure_external_id(key(source="qualys", source_key="CVE-2099-0010", owner_kind="host", owner_ref="h1"))


@pytest.mark.parametrize("order", [("a", "b"), ("b", "a")])
def test_a_source_exposure_with_one_member_open_is_sent_open(order):  # req-regscale-payload-9
    members = {"a": member("a", "open"), "b": member("b", "resolved")}
    rec = build_records([source_exposure(*(members[o] for o in order))], **SETTINGS).records[0]
    assert rec["status"] == "open"
    assert rec["external_id"] == SOURCE_ID
    assert "withdrawal" not in rec["raw_payload"]


@pytest.mark.parametrize("statuses", [("resolved", "resolved"), ("resolved", "withdrawn")])
def test_a_source_exposure_with_every_member_closed_is_sent_remediated(statuses):  # req-regscale-payload-9, remediation-4
    rec = build_records([source_exposure(member("a", statuses[0]), member("b", statuses[1]))], **SETTINGS).records[0]
    assert rec["status"] == "remediated" and rec["external_id"] == SOURCE_ID
    assert "withdrawal" not in rec["raw_payload"]  # one binary was fixed: remediated, not withdrawn


def test_a_closed_source_exposure_is_remediated_with_a_member_open():  # req-regscale-remediation-1
    rec = build_records([source_exposure(member("a"), member("b"), exposure_status="closed")], **SETTINGS).records[0]
    assert rec["status"] == "remediated"


def test_a_one_finding_exposure_is_unchanged():  # req-regscale-payload-9: no member list, the record as before
    rec = build_records([finding(vulnerabilities=({"vuln_id": "CVE-2026-1", "cvss_score": 7.5},))], **SETTINGS).records[0]
    assert rec == {
        "source": "tap", "external_id": ID1, "title": "Open SSH", "severity": "high",
        "first_seen_at": "2026-11-01T00:00:00Z", "status": "open", "detection_method": "scan", "detection_source": "qualys",
        "raw_payload": {"tap_finding_id": "f-1", "vdr_scheme": "stackarmor", "severity_basis": "cvss", "exposure": key(),
                        "factor_basis": {"likely_exploitable": "worst_case_unset", "internet_reachable": "worst_case_unset"}},
        "likely_exploitable": True, "internet_reachable": True, "cve_ids": ["CVE-2026-1"],
    }


def test_a_source_exposure_s_fields_come_from_every_member():  # req-regscale-payload-10
    early = member("b", detected="2026-10-01T00:00:00+00:00", description="first seen",
                   vulnerabilities=({"vuln_id": "CVE-2099-0010", "cvss_score": 5.0},))
    late = member("a", detected="2026-11-01T00:00:00Z",
                  vulnerabilities=({"vuln_id": "CVE-2099-0010", "aliases": ["CVE-2099-0011"], "cvss_score": 9.1},))
    rec = build_records([source_exposure(late, early)], **SETTINGS).records[0]
    assert rec["first_seen_at"] == "2026-10-01T00:00:00+00:00"
    assert rec["severity"] == "critical" and rec["raw_payload"]["severity_basis"] == "cvss"
    assert rec["cve_ids"] == ["CVE-2099-0010", "CVE-2099-0011"]
    assert rec["title"] == "widget b" and rec["description"] == "first seen"
    assert rec["raw_payload"]["tap_finding_id"] == "b"
    assert rec["raw_payload"]["tap_finding_ids"] == ["a", "b"]


def test_earliest_detection_compares_instants_not_strings():  # req-regscale-payload-10: Z and +00:00 forms mix
    a = member("a", detected="2026-11-01T09:00:00+09:00")  # 00:00Z, earlier than b
    b = member("b", detected="2026-11-01T01:00:00Z")
    assert build_records([source_exposure(a, b)], **SETTINGS).records[0]["first_seen_at"] == "2026-11-01T09:00:00+09:00"


def test_a_member_with_no_first_seen_does_not_make_the_exposure_unsendable():  # req-regscale-payload-6, -10
    out = build_records([source_exposure(member("a", detected=None), member("b"))], **SETTINGS)
    assert out.unsendable == 0 and out.records[0]["first_seen_at"] == "2026-11-01T00:00:00Z"
    assert out.records[0]["raw_payload"]["tap_finding_id"] == "b"
    none = build_records([source_exposure(member("a", detected=None), member("b", detected=None))], **SETTINGS)
    assert none.records == [] and none.unsendable == 1


def test_an_unscored_source_exposure_needs_every_member_unscored():  # req-regscale-payload-4, -10
    scored = member("b", vulnerabilities=({"vuln_id": "CVE-2099-0010", "cvss_score": 4.2},))
    rec = build_records([source_exposure(member("a"), scored)], **SETTINGS).records[0]
    assert rec["severity"] == "medium" and rec["raw_payload"]["severity_basis"] == "cvss"


def withdrawn(fid, at, reason):
    return member(fid, "withdrawn", withdrawn_at=at, withdrawal_reason=reason)


def test_every_member_withdrawn_carries_the_last_withdrawal():  # req-regscale-remediation-4
    rec = build_records([source_exposure(withdrawn("a", "2026-12-11T00:00:00Z", "later"),
                                         withdrawn("b", "2026-12-10T00:00:00Z", "earlier"))], **SETTINGS).records[0]
    assert rec["status"] == "remediated"
    assert rec["raw_payload"]["withdrawal"] == {"withdrawn_at": "2026-12-11T00:00:00Z", "reason": "later"}


@pytest.mark.parametrize(("reasons", "sent"), [(("same", "same"), "same"), (("one", "other"), None)])
def test_an_unknown_withdrawal_time_sends_null_and_only_a_shared_reason(reasons, sent):  # req-regscale-remediation-4
    rec = build_records([source_exposure(withdrawn("a", None, reasons[0]),
                                         withdrawn("b", "2026-12-10T00:00:00Z", reasons[1]))], **SETTINGS).records[0]
    assert rec["raw_payload"]["withdrawal"] == {"withdrawn_at": None, "reason": sent}


def test_one_member_withdrawn_and_one_open_is_open_with_no_withdrawal():  # req-regscale-remediation-4
    rec = build_records([source_exposure(withdrawn("a", "2026-12-10T00:00:00Z", "gone"), member("b"))], **SETTINGS).records[0]
    assert rec["status"] == "open" and "withdrawal" not in rec["raw_payload"]


def test_a_closure_is_sent_beside_the_status_and_only_when_there_is_one():  # req-regscale-remediation-5
    closure = {"reason": "superseded", "successors": ["vdr-exposure:abc"]}
    (closed,) = build_records([finding(exposure_status="closed", closure=closure)], **SETTINGS).records
    assert closed["status"] == "remediated" and closed["raw_payload"]["closure"] == closure
    (fixed,) = build_records([finding(exposure_status="closed")], **SETTINGS).records
    assert fixed["status"] == "remediated" and "closure" not in fixed["raw_payload"]
