"""req-regscale-report: emit() reports its one destination as core's run report requires, against the fake.

The context here is core's `RunReport` and core's `derive_outcome` over the attempts the run recorded, with
core's `seal` applied at the end, so a report core would refuse (`invalid_report`) fails these tests.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from tap_cares.emission import derive_outcome
from tap_cares.emitters import EmitterConfig
from tap_cares.run_report import RunReport, Scope, seal

from tap_plugin.regscale.emitters import trust_center_vdr
from tap_plugin.regscale.emitters.trust_center_vdr import TrustCenterVdrEmitter, destination_key
from tap_plugin.regscale.fake_trust_center import ApiKey, FakeTrustCenter
from tap_plugin.regscale.tests.test_delivery import KEY, SETTINGS, finding


@dataclass
class Permit:
    index: int
    proceed: bool


@dataclass
class ReportCtx:
    """The EmissionContext calls emit() makes, with core's report and core's outcome rule."""

    dry_run: bool = False
    deadline_at: datetime = field(default_factory=lambda: datetime.now(UTC) + timedelta(seconds=30))
    report: RunReport = field(default_factory=lambda: RunReport(owner_slug="regscale"))
    sends: list[dict[str, Any]] = field(default_factory=list)
    base: str = ""

    def confirm_account(self, identity: str) -> None:
        pass

    def record_versions(self, **kw: Any) -> None:
        pass

    def record_send(self, operation: str, idempotency_key: str | None = None) -> Permit:
        self.sends.append({"operation": operation, "proceeded": not self.dry_run,
                           "outcome": "not_sent" if self.dry_run else None})
        return Permit(len(self.sends) - 1, not self.dry_run)

    def record_outcome(self, permit: Permit, outcome: str, **kw: Any) -> None:
        self.sends[permit.index]["outcome"] = outcome

    def delivery_outcome(self) -> str:
        return derive_outcome(self.sends, {})


def emit(monkeypatch, fake: FakeTrustCenter, findings: list, *, dry_run: bool = False, settings: dict | None = None,
         envelope_extra: dict | None = None):
    monkeypatch.setattr(trust_center_vdr, "read_grid", lambda scheme: findings)
    ctx = ReportCtx(dry_run=dry_run)
    with fake.serve() as base:
        ctx.base = base
        envelope = {"api_key": KEY, "base_url": base, **(envelope_extra or {})}
        config = EmitterConfig(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), 1, 1, settings or SETTINGS, "s:k", envelope)
        TrustCenterVdrEmitter(config).emit(ctx)
        sealed = seal(ctx.report, outcome=ctx.delivery_outcome(), dry_run=dry_run, extra_values=[envelope])
    assert sealed.valid, sealed.report  # core would store this report, not replace it with invalid_report
    return ctx, sealed


def codes(sealed, level: str) -> list[str]:
    return list(sealed.report["counts"]["diagnostics"][level]["by_code"])


@pytest.fixture
def fake() -> FakeTrustCenter:
    return FakeTrustCenter([7], [ApiKey(KEY, allowed_source="tap", owner_id=42)])


def test_one_destination_declared_and_complete(monkeypatch, fake):  # req-regscale-report-1
    ctx, sealed = emit(monkeypatch, fake, [finding(1), finding(2)])
    [scope] = sealed.report["scopes"]
    assert scope["kind"] == "destination" and scope["status"] == "complete"
    assert scope["key"] == destination_key(host_of(ctx.base), 7)
    assert (sealed.status, sealed.conclusion) == ("complete", "complete")
    assert sealed.report["counts"]["component"] == {"selected": 2, "sendable": 2, "unsendable": 0}


def test_the_scope_key_survives_core_masking_with_a_tenant(monkeypatch):  # req-regscale-report-1
    tenant = "acme_federal"
    fake = FakeTrustCenter([7], [ApiKey(KEY, allowed_source="tap", owner_id=42, tenant_schema=tenant)], tenant_schema=tenant)
    ctx, sealed = emit(monkeypatch, fake, [finding(1)], envelope_extra={"tenant_schema": tenant})
    [scope] = sealed.report["scopes"]
    assert scope["key"] == destination_key(host_of(ctx.base), 7) and "REDACTED" not in str(sealed.report)
    assert scope["status"] == "complete"


def host_of(base: str) -> str:
    return base.split("://", 1)[1].rstrip("/")


def test_dry_run_is_complete_and_sends_nothing(monkeypatch, fake):  # req-regscale-report-1, -delivery-2
    _, sealed = emit(monkeypatch, fake, [finding(1)], dry_run=True)
    assert sealed.report["scopes"][0]["status"] == "complete" and sealed.conclusion == "complete"
    assert [m for m, _ in fake.request_log if m == "POST"] == []


def test_rejection_is_partial_and_returns(monkeypatch):  # req-regscale-report-2, -delivery-4
    fake = FakeTrustCenter([7], [ApiKey(KEY, allowed_source="tap")])
    _, sealed = emit(monkeypatch, fake, [finding(1), finding(2, first_detected_at="not-a-date")])
    scope = sealed.report["scopes"][0]
    assert (scope["status"], scope["reason"]) == ("partial", "partial") and "rejected" in scope["message"]
    assert (sealed.status, sealed.conclusion) == ("complete", "partial")
    assert codes(sealed, "error") == ["PUBLISH_WITHHELD"] and fake.published == []


def test_refused_key_is_failed_not_sent(monkeypatch):  # req-regscale-report-2, -delivery-5
    fake = FakeTrustCenter([7], [ApiKey("other")])
    _, sealed = emit(monkeypatch, fake, [finding(1)])
    scope = sealed.report["scopes"][0]
    assert (scope["status"], scope["reason"]) == ("failed", "not_sent")
    assert (sealed.status, sealed.conclusion) == ("complete", "failed")
    assert codes(sealed, "error") == ["ACCOUNT_CHECK_FAILED"]


def test_ingest_refused_is_failed_refused_and_key_masked(monkeypatch):  # req-regscale-report-2, -credential-4
    fake = FakeTrustCenter([7], [ApiKey(KEY)])
    _, sealed = emit(monkeypatch, fake, [finding(1)], settings={**SETTINGS, "system_id": 999})  # 404 envelope
    assert (sealed.report["scopes"][0]["status"], sealed.report["scopes"][0]["reason"]) == ("failed", "refused")
    assert codes(sealed, "error") == ["INGEST_REFUSED"] and KEY not in str(sealed.report)


def test_unsendable_holds_the_conclusion_below_the_scope(monkeypatch, fake):  # req-regscale-report-3
    _, sealed = emit(monkeypatch, fake, [finding(1), finding(2, first_detected_at=None)])
    assert sealed.report["scopes"][0]["status"] == "complete"  # the destination took all it was sent
    assert (sealed.conclusion, sealed.conclusion_reason) == ("partial", "publish_withheld")
    assert fake.published == []


def test_all_unsendable_concludes_failed(monkeypatch, fake):  # req-regscale-report-3, -delivery-9
    _, sealed = emit(monkeypatch, fake, [finding(i, first_detected_at=None) for i in range(3)])
    assert (sealed.status, sealed.conclusion) == ("complete", "failed")
    assert codes(sealed, "error") == ["ALL_FINDINGS_UNSENDABLE"]
    assert "3 findings under scheme stackarmor" in sealed.report["scopes"][0]["message"]


def test_all_unsendable_in_a_dry_run_still_concludes_failed(monkeypatch, fake):  # req-regscale-report-3
    _, sealed = emit(monkeypatch, fake, [finding(i, first_detected_at=None) for i in range(2)], dry_run=True)
    assert sealed.report["scopes"][0]["status"] == "complete"
    assert (sealed.conclusion, sealed.conclusion_reason) == ("failed", "all_findings_unsendable")


def test_nothing_selected_is_failed_not_sent_with_a_warning(monkeypatch, fake):  # req-regscale-report-4, -delivery-9
    _, sealed = emit(monkeypatch, fake, [])
    assert (sealed.report["scopes"][0]["status"], sealed.report["scopes"][0]["reason"]) == ("failed", "not_sent")
    assert (sealed.status, sealed.conclusion) == ("complete", "failed")
    assert codes(sealed, "warn") == ["NOTHING_SELECTED"] and codes(sealed, "error") == []


def test_a_fault_raises_with_the_scope_declared(monkeypatch, fake):  # req-regscale-report-1
    def broken(scheme):
        raise RuntimeError("grid unreadable")

    monkeypatch.setattr(trust_center_vdr, "read_grid", broken)
    ctx = ReportCtx()
    with fake.serve() as base:
        config = EmitterConfig(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), 1, 1, SETTINGS, "s:k", {"api_key": KEY, "base_url": base})
        with pytest.raises(RuntimeError, match="grid unreadable"):
            TrustCenterVdrEmitter(config).emit(ctx)
    assert ctx.report.declared_scopes() == [Scope("destination", destination_key(host_of(base), 7))]


def test_a_deleted_finding_that_cannot_be_rebuilt_is_named_in_the_report(monkeypatch, fake):  # req-regscale-remediation-6
    from tap_plugin.regscale.payload import GridFindings

    findings = GridFindings([finding(1)])
    findings.unrebuilt = ({"exposure_id": "x-9", "external_id": "vdr-exposure:abc"},)
    _, sealed = emit(monkeypatch, fake, findings)
    assert codes(sealed, "warn") == ["FINDING_DELETED_NO_HISTORY"]
    assert sealed.report["scopes"][0]["status"] == "complete"  # the destination took all it was sent
    assert (sealed.conclusion, sealed.conclusion_reason) == ("partial", "publish_withheld")  # as for unsendable
    assert fake.published == []
    assert sealed.report["counts"]["component"]["deleted_unrebuilt"] == 1
    assert "vdr-exposure:abc" in json.dumps(sealed.report)


def test_only_unrebuilt_deleted_findings_concludes_failed(monkeypatch, fake):  # req-regscale-remediation-6
    from tap_plugin.regscale.payload import GridFindings

    findings = GridFindings()
    findings.unrebuilt = ({"exposure_id": "x-9", "external_id": "vdr-exposure:abc"},)
    _, sealed = emit(monkeypatch, fake, findings)
    assert (sealed.status, sealed.conclusion) == ("complete", "failed")
    assert codes(sealed, "error") == ["ALL_FINDINGS_UNSENDABLE"] and codes(sealed, "warn") == ["FINDING_DELETED_NO_HISTORY"]
