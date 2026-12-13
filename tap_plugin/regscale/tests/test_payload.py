"""req-regscale-payload: the exposure-to-record mapping, as a pure function."""

import pytest

from tap_plugin.regscale.payload import Finding, build_records, exposure_external_id, severity_for_score

SETTINGS = {"source": "tap", "vdr_scheme": "max", "unscored_severity": "critical"}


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
    assert rec["raw_payload"]["factor_basis"] == {"likely_exploitable": "backed", "internet_reachable": "backed"}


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
