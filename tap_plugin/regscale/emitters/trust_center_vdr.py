"""TrustCenterVdrEmitter: one ingest record per evaluated finding, then Trust Center's own report.

Spec: specs/spec-regscale-v0.md (req-regscale-emitter, -credential, -configuration, -payload,
-delivery, -remediation).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.emitters import EmitterBase, EmitterConfig
from tap_cares.run_report import Scope, outcome_scope

from tap_plugin.regscale.delivery import DeliveryFailed, TrustCenterClient, deliver
from tap_plugin.regscale.payload import SEVERITIES, build_records, read_grid
from tap_plugin.regscale.self_test import run_self_test

# Call-site tokens (minted via scripts/log-site-id; unique within this file).
_SITE_DELIVERY_FAILED = "70e1"
_SITE_NOTHING_SELECTED = "582c"
_SITE_DELETED_UNREBUILT = "c41e"

if TYPE_CHECKING:
    from tap_cares.collectors.readiness import CollectorSelfTestResult
    from tap_cares.emission import EmissionContext


class TrustCenterVdrEmitter(EmitterBase):
    """Sends a TAP instance's VDR findings to one RegScale Trust Center system."""

    EMITTER_VERSION: ClassVar[int] = 1
    # Approved for v0 by George (Q129, 2026-11-28; req-regscale-emitter-4). Measured: a full send of
    # 94 playground findings to the loopback fake took ~0.55 s. Re-measured on the field box against
    # the real Trust Center before release; a real run far below this goes back to George as a
    # proposed tighter value.
    DEADLINE: ClassVar[timedelta] = timedelta(minutes=10)
    SECRET_KIND: ClassVar[str] = "regscale_trust_center"
    SECRET_SCHEMA: ClassVar[str] = "tap_plugin.regscale:schemas/regscale_trust_center.schema.json"
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = False

    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = {
        "$id": "https://github.com/unified-systems-com/regscale-tap/schemas/trust_center_vdr.config.v1.json",
        "title": "Trust Center VDR",
        "description": "What to send to a RegScale Trust Center, and where (req-regscale-configuration).",
        "type": "object",
        "additionalProperties": False,
        "required": ["system_id", "source", "vdr_scheme", "publish_report", "unscored_severity"],
        "properties": {
            "system_id": {
                "type": "integer", "minimum": 1, "title": "Trust Center system id",
                "description": "The Trust Center system the findings go to.",
            },
            "source": {
                "type": "string", "pattern": "^[a-z0-9_.-]{1,64}$", "title": "Source",
                "description": (
                    "The source on every ingest record; it must equal the key's allowed_source when the key is bound. "
                    "Changing it starts a new namespace in Trust Center and leaves findings sent under the old value "
                    "open: to change it, make a new configuration and close the old namespace in RegScale."
                ),
            },
            "vdr_scheme": {
                "type": "string", "pattern": "^[a-z0-9_.-]{1,64}$", "title": "VDR evaluation scheme",
                "description": "The fedramp_20x_vdr scheme whose method-backed PAIN the records carry, e.g. stackarmor. Every exposure is sent, evaluated or not.",
            },
            "publish_report": {
                "type": "boolean", "title": "Publish the Vulnerability Detail Report",
                "description": "Call vdr/publish after a complete ingest. Needs the key owner's CanManageContent role.",
            },
            "unscored_severity": {
                "type": "string", "enum": list(SEVERITIES), "title": "Severity for unscored findings",
                "description": (
                    "The severity sent for a finding none of whose vulnerabilities has a CVSS score. "
                    "critical matches TAP's worst-case reading of unset VDR factors."
                ),
            },
        },
    }

    @classmethod
    def self_test(cls, config: EmitterConfig) -> CollectorSelfTestResult:
        """One read-only profile call: the key works and reaches its Trust Center (req-regscale-credential, Q128a)."""
        return run_self_test(config.secret_data)

    def emit(self, ctx: EmissionContext) -> None:
        """Send, then report the one destination with the status its delivery outcome allows (req-regscale-delivery).

        A delivery that stops short (`DeliveryFailed`) is not an exception to core: it is an error
        diagnostic, and the destination scope takes the status `ctx.delivery_outcome()` allows, so the run
        closes `complete` with the delivery result in its conclusion (req-tap-cares-run-conclusion-8).
        Only a fault in this code, or core's own refusal, raises.
        """
        settings = self.config.settings
        system_id = int(settings["system_id"])
        client = TrustCenterClient(self.config.secret_data, ctx.deadline_at)
        destination = Scope("destination", destination_key(client.host, system_id))
        ctx.report.declare_scopes([destination])
        stopped: DeliveryFailed | None = None
        try:
            findings = read_grid(settings["vdr_scheme"])
            unrebuilt = list(getattr(findings, "unrebuilt", ()))
            if unrebuilt:
                # Never silently skipped: Trust Center keeps whatever it was last sent for these (George, Q479 b).
                ctx.report.count("deleted_unrebuilt", len(unrebuilt))
                ctx.report.warn(
                    _SITE_DELETED_UNREBUILT,
                    "FINDING_DELETED_NO_HISTORY",
                    f"{len(unrebuilt)} closed exposures whose finding was deleted have no finding history to rebuild a "
                    "record from; nothing was sent for them.",
                    message_data={"exposures": unrebuilt},
                )
            records = build_records(
                findings,
                source=settings["source"],
                vdr_scheme=settings["vdr_scheme"],
                unscored_severity=settings["unscored_severity"],
            )
            records = replace(records, unrebuilt=len(unrebuilt))
            ctx.report.count("selected", records.selected)
            ctx.report.count("sendable", len(records.records))
            ctx.report.count("unsendable", records.unsendable)
            try:
                deliver(ctx, client, records, settings, self.config.secret_data["api_key"])
            except DeliveryFailed as exc:
                stopped = exc
        finally:
            client.close()

        outcome = ctx.delivery_outcome()
        status, reason = outcome_scope(outcome, ctx.dry_run)
        if stopped is not None:
            ctx.report.error(_SITE_DELIVERY_FAILED, stopped.code, str(stopped))
            if status == "complete":
                # The destination took everything sent, or nothing was sent in a dry run, but delivery still
                # fell short (the report withheld for unsendable findings, or every finding unsendable): the
                # conclusion says so, worse than the scope (req-tap-cares-run-conclusion-5).
                ctx.report.conclude("partial" if outcome == "delivered" else "failed", reason=stopped.code.lower())
        elif outcome == "not_sent" and not ctx.dry_run:
            ctx.report.warn(
                _SITE_NOTHING_SELECTED,
                "NOTHING_SELECTED",
                "The grid holds no exposure with a finding; nothing was sent.",
                message_data={"vdr_scheme": settings["vdr_scheme"]},
            )
        ctx.report.scope_done(destination, status, reason=reason, message=str(stopped) if stopped else "")
        ctx.report.set_summary(_summary(outcome, records.selected, len(records.records), system_id, ctx.dry_run, stopped))


def destination_key(host: str, system_id: int) -> str:
    """The destination scope's key: the Trust Center host and the system the findings go to.

    No tenant: core masks every envelope string found in the report (req-tap-cares-run-report-6), and `tenant_schema`
    is one, so a key carrying it would be stored as `host:***REDACTED***:...`. The host is safe, because the envelope
    holds the whole `base_url`, scheme included, never the bare host. The account identity keeps the tenant.
    """
    return f"{host}:system/{system_id}"


def _summary(outcome: str, selected: int, sendable: int, system_id: int, dry_run: bool, stopped: DeliveryFailed | None) -> str:
    if dry_run:
        head = f"Dry run: {sendable} of {selected} findings would go to system {system_id}; nothing was sent."
    else:
        head = f"{sendable} of {selected} findings for system {system_id}: {outcome}."
    # The code, not the text: the text can list every rejected record and the summary is bounded; the full
    # text is in the error diagnostic and the scope's message.
    return f"{head} Stopped: {stopped.code}." if stopped is not None else head
