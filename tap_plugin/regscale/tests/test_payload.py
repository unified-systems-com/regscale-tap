"""req-regscale-payload: the finding-to-record mapping, as a pure function."""

import pytest

from tap_plugin.regscale.payload import Finding, build_records, severity_for_score

SETTINGS = {"source": "tap", "vdr_scheme": "max", "unscored_severity": "critical"}


def finding(**kw):
    base = dict(
        entity_id="f-1", source="qualys", source_key="QID-1", name="Open SSH", summary="", description="",
        status="open", first_detected_at="2026-11-01T00:00:00Z", likely_exploitable=None,
        internet_reachable=None, vulnerabilities=(),
    )
    base.update(kw)
    return Finding(**base)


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
    assert a["external_id"] == b["external_id"] == "qualys:QID-1"


def test_unset_kept_unset():  # req-regscale-payload-5
    rec = build_records([finding()], **SETTINGS).records[0]
    assert "likely_exploitable" not in rec and "internet_reachable" not in rec and "pain_rating" not in rec


def test_set_factors_sent():
    rec = build_records([finding(likely_exploitable=False, internet_reachable=True)], **SETTINGS).records[0]
    assert rec["likely_exploitable"] is False and rec["internet_reachable"] is True


def test_no_invented_first_seen():  # req-regscale-payload-6
    out = build_records([finding(), finding(source_key="QID-2", first_detected_at=None)], **SETTINGS)
    assert [r["external_id"] for r in out.records] == ["qualys:QID-1"]
    assert out.unsendable == 1 and out.selected == 2


def test_resolved_sent_remediated():  # req-regscale-remediation-1
    rec = build_records([finding(status="resolved")], **SETTINGS).records[0]
    assert rec["status"] == "remediated" and "remediated_at" not in rec


def test_cve_ids_sorted_and_deduplicated():
    f = finding(vulnerabilities=({"vuln_id": "CVE-2026-2", "aliases": ["GHSA-x", "CVE-2026-1"]}, {"vuln_id": "CVE-2026-1"}))
    assert build_records([f], **SETTINGS).records[0]["cve_ids"] == ["CVE-2026-1", "CVE-2026-2"]


def test_title_falls_back():
    assert build_records([finding(name="", summary="")], **SETTINGS).records[0]["title"] == "qualys:QID-1"


@pytest.mark.parametrize("scheme", ['max" OR 1=1 OR "', "MAX", "", "a" * 65, "max\n"])
def test_read_grid_refuses_a_scheme_outside_the_pattern(scheme):  # req-regscale-payload-1
    from tap_plugin.regscale.payload import read_grid

    with pytest.raises(ValueError, match="is not"):
        read_grid(scheme)
