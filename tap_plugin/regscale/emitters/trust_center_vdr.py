"""TrustCenterVdrEmitter: one ingest record per evaluated finding, then Trust Center's own report.

Spec: specs/spec-regscale-v0.md (req-regscale-emitter, -credential, -configuration, -payload,
-delivery, -remediation).
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any, ClassVar

from tap_cares.emitters import EmitterBase, EmitterConfig

from tap_plugin.regscale.delivery import TrustCenterClient, deliver
from tap_plugin.regscale.payload import SEVERITIES, build_records, read_grid
from tap_plugin.regscale.self_test import run_self_test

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
                "description": "The fedramp_20x_vdr scheme whose evaluations select and describe the findings, e.g. max.",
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
        settings = self.config.settings
        records = build_records(
            read_grid(settings["vdr_scheme"]),
            source=settings["source"],
            vdr_scheme=settings["vdr_scheme"],
            unscored_severity=settings["unscored_severity"],
        )
        client = TrustCenterClient(self.config.secret_data, ctx.deadline_at)
        try:
            deliver(ctx, client, records, settings, self.config.secret_data["api_key"])
        finally:
            client.close()
