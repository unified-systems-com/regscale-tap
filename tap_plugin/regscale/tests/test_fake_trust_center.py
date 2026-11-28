"""Drive FakeTrustCenter over real HTTP (urllib.request) on loopback."""

import json
import urllib.error
import urllib.request

import pytest

from tap_plugin.regscale.tests.fake_trust_center import ApiKey, FakeTrustCenter

SYS = 42
TENANT = "acme_federal"
KEYS = [
    ApiKey("k-unbound", name="unbound"),
    ApiKey("k-regscale", allowed_source="regscale", name="regscale-bound"),
    ApiKey("k-trivy", allowed_source="trivy", name="trivy-bound"),
    ApiKey("k-poam", scope="ingest.poam.write", name="poam"),
    ApiKey("k-other-tenant", tenant_schema="someone_else", name="other-tenant"),
]


def rec(**over):
    r = {"source": "trivy", "external_id": "CVE-2026-0001@img", "title": "openssl overflow",
         "severity": "high", "first_seen_at": "2026-11-01T00:00:00Z"}
    r.update(over)
    return r


def call(base, method, path, key="k-unbound", body=None, headers=None):
    hdrs = {"Content-Type": "application/json"}
    if key is not None:
        hdrs["X-API-Key"] = key
    hdrs.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


INGEST = f"/api/v1/fedramp/20x/systems/{SYS}/vdr/findings/ingest/"
LIST = f"/api/v1/fedramp/20x/systems/{SYS}/vdr/findings/"


def ingest(base, findings, **kw):
    return call(base, "POST", INGEST, body={"findings": findings}, **kw)


@pytest.fixture
def fake():
    return FakeTrustCenter({SYS: "Prod"}, KEYS, tenant_schema=TENANT)


@pytest.fixture
def base(fake):
    with fake.serve() as url:
        assert url.startswith("http://127.0.0.1:")
        yield url


def test_create_lands_and_reads_back(base):
    status, body = ingest(base, [rec(cve_ids=["CVE-2026-0001"], affected_resource="img:1")])
    assert status == 202
    assert body == {"accepted": 1, "created": 1, "rejected": [], "gap_fill_only": []}
    status, rows = call(base, "GET", LIST)
    assert status == 200 and isinstance(rows, list) and len(rows) == 1
    f = rows[0]
    assert (f["source"], f["external_id"], f["severity"]) == ("trivy", "CVE-2026-0001@img", "high")
    assert f["cve_ids"] == ["CVE-2026-0001"] and f["pain_rating"] == 5
    status, one = call(base, "GET", LIST + f"?id={f['id']}")
    assert status == 200 and [x["id"] for x in one] == [f["id"]]
    status, page = call(base, "GET", LIST + "?page=1")
    assert page["count"] == 1 and page["page_size"] == 50 and len(page["results"]) == 1


def test_unchanged_resend_is_idempotent(base, fake):
    ingest(base, [rec()])
    before = fake.findings(SYS)[0]
    status, body = ingest(base, [rec()])
    assert status == 202
    assert body == {"accepted": 1, "created": 0, "rejected": [], "gap_fill_only": []}
    after = fake.findings(SYS)
    assert len(after) == 1 and after[0] == before


def test_changed_resend_updates(base):
    ingest(base, [rec()])
    status, body = ingest(base, [rec(severity="critical", title="openssl RCE")])
    assert body == {"accepted": 1, "created": 0, "rejected": [], "gap_fill_only": []}
    rows = call(base, "GET", LIST)[1]
    assert len(rows) == 1 and rows[0]["severity"] == "critical" and rows[0]["title"] == "openssl RCE"


def test_rejected_records_report_index_and_error(base):
    bad_missing = rec()
    del bad_missing["first_seen_at"]
    status, body = ingest(base, [rec(), bad_missing, rec(external_id="x2", severity="severe")])
    assert status == 202
    assert body["accepted"] == 1 and body["created"] == 1 and body["gap_fill_only"] == []
    assert [r["index"] for r in body["rejected"]] == [1, 2]
    assert "first_seen_at" in body["rejected"][0]["error"]
    assert "severity" in body["rejected"][1]["error"]


def test_unknown_fields_accepted_and_recorded(base, fake):
    status, body = ingest(base, [rec(tap_run_id="r-1", status="remediated")])
    assert body["accepted"] == 1
    assert fake.ingest_log[-1]["record"]["tap_run_id"] == "r-1"
    # status via ingest is undocumented: recorded, not applied
    assert call(base, "GET", LIST)[1][0]["status"] == "open"


def test_gap_fill_only_for_unbound_key_on_privileged_source(base):
    status, body = ingest(base, [rec(source="regscale", external_id="V-1", assignee="")], key="k-regscale")
    assert body == {"accepted": 1, "created": 1, "rejected": [], "gap_fill_only": []}
    status, body = ingest(base, [rec(source="regscale", external_id="V-1", title="overwrite attempt",
                                     assignee="mallory")], key="k-unbound")
    assert status == 202
    assert body == {"accepted": 1, "created": 0, "rejected": [], "gap_fill_only": [0]}
    f = call(base, "GET", LIST)[1][0]
    assert f["title"] == "openssl overflow"  # non-blank field untouched
    assert f["assignee"] == "mallory"  # blank field filled


def test_bound_key_rejects_other_source(base):
    status, body = ingest(base, [rec(source="regscale", external_id="V-9")], key="k-trivy")
    assert body["accepted"] == 0 and body["rejected"][0]["index"] == 0 and body["gap_fill_only"] == []


def test_privileged_set_is_configurable():
    fake = FakeTrustCenter([SYS], KEYS, privileged_sources={"trivy"})
    with fake.serve() as base:
        assert ingest(base, [rec()])[1]["gap_fill_only"] == [0]
        assert ingest(base, [rec(source="regscale")])[1]["gap_fill_only"] == []


@pytest.mark.parametrize("key,expected", [(None, 401), ("nope", 401), ("k-poam", 403), ("k-other-tenant", 403)])
def test_auth_failures(base, fake, key, expected):
    status, body = ingest(base, [rec()], key=key)
    assert status == expected
    assert set(body["error"]) >= {"code", "message", "request_id"}
    assert fake.findings(SYS) == []


def test_tenant_header_required_on_shared_host():
    fake = FakeTrustCenter([SYS], KEYS, tenant_schema=TENANT, tenant_header="required")
    with fake.serve() as base:
        assert ingest(base, [rec()])[0] == 404
        assert ingest(base, [rec()], headers={"X-Tenant-Schema": "nobody"})[0] == 404
        status, body = ingest(base, [rec()], headers={"X-Tenant-Schema": TENANT})
        assert status == 202 and body["created"] == 1


def test_tenant_header_ignored_mode(base):
    assert ingest(base, [rec()], headers={"X-Tenant-Schema": "whatever"})[0] == 202


def test_unknown_system_is_404(base):
    status, body = call(base, "POST", "/api/v1/fedramp/20x/systems/999/vdr/findings/ingest/",
                        body={"findings": [rec()]})
    assert status == 404 and body["error"]["code"] == "not_found"
    assert call(base, "GET", "/api/v1/fedramp/20x/systems/999/vdr/findings/")[0] == 404


def test_unimplemented_filter_fails_loudly(base):
    assert call(base, "GET", LIST + "?ordering=title")[0] == 501
