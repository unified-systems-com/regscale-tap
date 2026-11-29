"""The emitter's self-test: one read-only call proving the credential reaches its Trust Center (Q128a).

House standard (spec-tap-cares-collector.md § Live Check Boundary and § Bounded Latency): semi-live,
read-only, no writes, and bounded by core's per-check budget, LIVE_CHECK_TIMEOUT_SECONDS. Runs as
phase 1 of every emission, dry runs included, and as the whole of a --self-test run.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from tap_cares.collectors.readiness import (
    LIVE_CHECK_TIMEOUT_SECONDS,
    CollectorReadinessStatus,
    CollectorSelfTestResult,
    check_fail,
    check_pass,
)

from tap_plugin.regscale.delivery import TrustCenterClient, _envelope_error, _redact, profile_id


def run_self_test(envelope: dict[str, Any]) -> CollectorSelfTestResult:
    deadline = datetime.now(UTC) + timedelta(seconds=LIVE_CHECK_TIMEOUT_SECONDS)
    client = TrustCenterClient(envelope, deadline)
    try:
        response = client.request("GET", "/api/auth/profile/")
    finally:
        client.close()
    api_key = envelope.get("api_key", "")
    if response.timed_out or response.status is None:
        check = check_fail(
            "TRUST_CENTER_REACHABLE",
            f"Trust Center at {client.host} did not answer within {LIVE_CHECK_TIMEOUT_SECONDS}s.",
            readiness_status=CollectorReadinessStatus.ERROR,
        )
    elif response.status in (401, 403):
        check = check_fail(
            "TRUST_CENTER_CREDENTIAL",
            _redact(f"Trust Center refused the key: status {response.status} {_envelope_error(response.body)}", api_key),
            readiness_status=CollectorReadinessStatus.MISCONFIGURED,
        )
    elif response.status != 200 or profile_id(response.body, api_key) is None:
        check = check_fail(
            "TRUST_CENTER_PROFILE",
            _redact(f"The profile read returned status {response.status} {_envelope_error(response.body)}", api_key),
            readiness_status=CollectorReadinessStatus.ERROR,
        )
    else:
        check = check_pass(
            "TRUST_CENTER_CREDENTIAL",
            "The key authenticates to the Trust Center.",
            context={"host": client.host, "tenant": client.tenant, "profile_id": profile_id(response.body, api_key)},
        )
    return CollectorSelfTestResult.from_checks([check])
