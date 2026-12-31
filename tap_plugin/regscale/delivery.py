"""Delivery to a Trust Center (req-regscale-delivery, -credential).

`deliver` is written against a narrow context (the four calls of core's EmissionContext it uses)
and a `TrustCenterClient`, so it runs against the fake without a database.
"""

from __future__ import annotations

import re

import json

import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from tap_cares.collectors.timeout import CeilingExceeded, run_with_ceiling

from tap_plugin.regscale.payload import Records


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class Context(Protocol):
    dry_run: bool
    deadline_at: datetime

    def confirm_account(self, identity: str) -> None: ...
    def record_send(self, operation: str, idempotency_key: str | None = None) -> Any: ...
    def record_outcome(self, permit: Any, outcome: str, **kwargs: Any) -> None: ...
    def record_versions(self, *, payload_format: str | None = None, destination_api: str | None = None) -> None: ...


class DeliveryFailed(RuntimeError):
    """Delivery stopped short; the text is built only from documented fields, with the key redacted.

    `code` is the run report's `message_code` for it (req-tap-cares-run-diagnostics). The emitter turns it
    into an error diagnostic and the destination scope's status, and returns normally.
    """

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


class AllFindingsUnsendable(DeliveryFailed):
    """Findings were selected but none could be sent (req-regscale-delivery-9)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="ALL_FINDINGS_UNSENDABLE")


class _InMemoryTrustAdapter(HTTPAdapter):
    """Verifies the server against the envelope's CA bundle alone, held in memory (regscale-tap#20).

    The bundle is loaded with `ssl.create_default_context(cadata=...)`, so it never touches disk and a killed
    run leaves nothing behind. The context goes to every pool this adapter opens.
    """

    def __init__(self, ca_bundle: str) -> None:
        # Set before HTTPAdapter.__init__, which calls init_poolmanager.
        self.ssl_context = ssl.create_default_context(cadata=ca_bundle)
        super().__init__()

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["ssl_context"] = self.ssl_context
        super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args: Any, **kwargs: Any) -> Any:
        kwargs["ssl_context"] = self.ssl_context
        return super().proxy_manager_for(*args, **kwargs)

    def cert_verify(self, conn: Any, url: str, verify: Any, cert: Any) -> None:
        super().cert_verify(conn, url, verify, cert)
        # With verify=True, requests points the connection at its default bundle (certifi), and urllib3 would
        # load that into this context beside the envelope's. Clearing it keeps the bundle the only trust store.
        conn.ca_certs = None
        conn.ca_cert_dir = None


@dataclass
class Response:
    status: int | None
    body: Any
    timed_out: bool = False


class TrustCenterClient:
    """`requests` with no environment proxies, no redirects, and a timeout of the time left to the deadline."""

    def __init__(self, envelope: dict[str, Any], deadline_at: datetime) -> None:
        self._base = envelope["base_url"].rstrip("/")
        parts = urlsplit(self._base)
        # The envelope schema already requires https; the client holds the line itself, so an envelope that
        # skipped validation cannot put the key on the wire in clear. Plain http only to loopback (the fake).
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS):
            raise ValueError(f"Trust Center base_url must be https, got scheme {parts.scheme or '(none)'!r}")
        self._deadline_at = deadline_at
        self._session = requests.Session()
        self._session.trust_env = False
        self._session.headers["X-API-Key"] = envelope["api_key"]
        if envelope.get("tenant_schema"):
            self._session.headers["X-Tenant-Schema"] = envelope["tenant_schema"]
        if envelope.get("ca_bundle"):
            # In memory, never a file (regscale-tap#20). Mounted for https only: plain http is the loopback fake.
            try:
                adapter = _InMemoryTrustAdapter(envelope["ca_bundle"])
            except ssl.SSLError as exc:
                raise ValueError("Trust Center ca_bundle holds no usable PEM certificate") from exc
            self._session.mount("https://", adapter)
        # The destination as the account identity names it: host, any explicit port, and the base path, so
        # two endpoints on one hostname are two identities (req-regscale-credential-2).
        self.host = f"{(parts.hostname or '')}{f':{parts.port}' if parts.port else ''}{parts.path}"
        self.tenant = envelope.get("tenant_schema") or "-"

    def close(self) -> None:
        self._session.close()

    def _timeout(self) -> float:
        left = (self._deadline_at - datetime.now(UTC)).total_seconds()
        return max(left, 0.001)  # derived from DEADLINE, never a chosen number (req-regscale-delivery-8)

    def request(self, method: str, path: str, *, json: Any = None) -> Response:
        """One request, bounded by the deadline in wall-clock time (req-regscale-delivery-8).

        `requests`' timeout bounds inactivity, not the whole exchange, so a response trickled a byte at a
        time could outlive it. Core's `run_with_ceiling` bounds the wait itself. An attempt abandoned there
        may still land on the far end; that is safe here: an ingest re-send is an upsert by
        `source`/`external_id`, delivery never retries (req-regscale-delivery-7), and the caller records
        the attempt `unknown`.
        """

        def attempt() -> Response:
            response = self._session.request(
                method, self._base + path, json=json, timeout=self._timeout(),
                allow_redirects=False, verify=True,
            )
            try:
                body = response.json()
            except ValueError:
                body = None
            return Response(status=response.status_code, body=body)

        try:
            return run_with_ceiling(attempt, self._timeout(), name=f"regscale-trust-center {method} {path}")
        except (CeilingExceeded, requests.Timeout, requests.ConnectionError):
            return Response(status=None, body=None, timed_out=True)


#: A string profile id: identifier characters only, so it can't split the `host:tenant:id` account identity
#: or carry control characters into it.
_PROFILE_ID = re.compile(r"[A-Za-z0-9._-]+")


def profile_id(body: Any, api_key: str) -> int | str | None:
    """The profile's `id` as an opaque value, or None.

    A live Trust Center answers with a non-numeric string id (observed on the field box, 2026-11-29); the
    document's fake used an integer. Either is kept: an integer, or a non-empty string. The id is persisted
    in the account identity and the self-test context, so an answer that would carry the key is refused: a
    string containing it, a boolean, or anything else."""
    value = body.get("id") if isinstance(body, dict) else None
    if type(value) is int:
        return value
    if isinstance(value, str) and _PROFILE_ID.fullmatch(value) and not (api_key and api_key in value):
        return value
    return None


def account_identity(host: str, tenant: str, owner: int | str) -> str:
    """The `confirm_account` identity. The owner is written type-tagged (JSON), so integer 1 and string "1" differ."""
    return f"{host}:{tenant}:{json.dumps(owner)}"


def _redact(text: str, api_key: str) -> str:
    return text.replace(api_key, "[redacted]") if api_key else text


def _envelope_error(body: Any) -> str:
    """The documented error envelope's code, message and request_id, nothing else (ErrorEnvelopeDetail)."""
    detail = body.get("error") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        parts = [f"{k}={detail[k]}" for k in ("code", "message", "request_id") if isinstance(detail.get(k), str)]
        return " ".join(parts)
    if isinstance(detail, str):
        return f"message={detail}"
    return ""


def deliver(ctx: Context, client: TrustCenterClient, records: Records, settings: dict[str, Any], api_key: str) -> None:
    system_id = int(settings["system_id"])
    if not ctx.dry_run:
        # Confirm the account before the first send; a dry run contacts nothing (regscale-tap#4).
        profile = client.request("GET", "/api/auth/profile/")
        owner = profile_id(profile.body, api_key)
        if profile.status != 200 or owner is None:
            raise DeliveryFailed(
                _redact(f"account check failed: status {profile.status} {_envelope_error(profile.body)}", api_key),
                code="ACCOUNT_CHECK_FAILED",
            )
        ctx.confirm_account(account_identity(client.host, client.tenant, owner))

    if not records.records:
        if records.unsendable:
            raise AllFindingsUnsendable(
                f"{records.unsendable} findings under scheme {settings['vdr_scheme']} have no "
                "first_detected_at; nothing was sent"
            )
        if records.unrebuilt:
            raise AllFindingsUnsendable(
                f"{records.unrebuilt} closed exposures under scheme {settings['vdr_scheme']} lost their finding and "
                "have no finding history to rebuild a record from; nothing was sent"
            )
        return  # nothing selected: the run concludes not_sent

    ctx.record_versions(payload_format="trust-center-vdr-ingest", destination_api="trust-center-api-v1")
    permit = ctx.record_send("ingest")
    if not permit.proceed:
        return
    sent = len(records.records)
    response = client.request(
        "POST", f"/api/v1/fedramp/20x/systems/{system_id}/vdr/findings/ingest/", json={"findings": records.records}
    )
    if response.timed_out or response.status is None or response.status >= 500:
        ctx.record_outcome(permit, "unknown", response_status=response.status)
        raise DeliveryFailed(f"ingest: no reliable answer (status {response.status})", code="INGEST_NO_ANSWER")
    if response.status != 202 or not isinstance(response.body, dict):
        ctx.record_outcome(permit, "refused", response_status=response.status)
        raise DeliveryFailed(
            _redact(f"ingest refused: status {response.status} {_envelope_error(response.body)}", api_key),
            code="INGEST_REFUSED",
        )

    body = response.body
    accepted = int(body.get("accepted") or 0)
    rejected_raw = body.get("rejected") or []
    rejected_items = [r for r in rejected_raw if isinstance(r, dict)]
    rejected = len(rejected_raw)  # a malformed entry is still a rejection, never silently dropped
    gap_fill = len(body.get("gap_fill_only") or [])
    counts = {"created": int(body.get("created") or 0), "gap_fill_only": gap_fill, "unsendable": records.unsendable}

    # What the ingest itself left undone: the attempt is `partial`, not `delivered`, when any is true.
    ingest_gaps: list[str] = []
    if rejected:
        detail = "; ".join(f"index {r.get('index')}: {r.get('error')}" for r in rejected_items)
        malformed = rejected - len(rejected_items)
        ingest_gaps.append(f"{rejected} rejected ({detail}{'; ' if detail and malformed else ''}"
                           f"{f'{malformed} unreadable' if malformed else ''})")
    if accepted + rejected < sent:
        ingest_gaps.append(f"{sent - accepted - rejected} unaccounted for")
    if gap_fill:
        ingest_gaps.append(f"{gap_fill} gap-fill-only")
    if not ingest_gaps and accepted != sent:
        ingest_gaps.append(f"accepted {accepted} of {sent}")
    ctx.record_outcome(
        permit, "partial" if ingest_gaps else "delivered", response_status=response.status, accepted=accepted,
        rejected=rejected, counts=counts,
    )

    # Findings never sent (no first-seen time) also hold the publish back; they are not the ingest's gap.
    blockers = ingest_gaps + ([f"{records.unsendable} unsendable"] if records.unsendable else [])
    # Nor is a deleted finding nothing could be rebuilt for: the destination still shows it open (Q479 b).
    blockers += [f"{records.unrebuilt} deleted findings not rebuilt"] if records.unrebuilt else []

    if blockers:
        reason = "ingest incomplete, report not published: " + ", ".join(blockers)
        raise DeliveryFailed(_redact(reason, api_key), code="PUBLISH_WITHHELD")
    if not settings["publish_report"]:
        return

    permit = ctx.record_send("publish")
    if not permit.proceed:
        return
    response = client.request("POST", f"/api/v1/fedramp/20x/systems/{system_id}/vdr/publish/")
    if response.timed_out or response.status is None or response.status >= 500:
        ctx.record_outcome(permit, "unknown", response_status=response.status)
        raise DeliveryFailed(f"publish: no reliable answer (status {response.status})", code="PUBLISH_NO_ANSWER")
    if response.status >= 300:
        ctx.record_outcome(permit, "refused", response_status=response.status)
        raise DeliveryFailed(
            _redact(f"publish refused: status {response.status} {_envelope_error(response.body)}", api_key),
            code="PUBLISH_REFUSED",
        )
    if response.status != 201:  # the document defines only 201 VDRReportPublishResponse; any other 2xx proves nothing
        ctx.record_outcome(permit, "unknown", response_status=response.status)
        raise DeliveryFailed(f"publish: undocumented answer (status {response.status})", code="PUBLISH_UNDOCUMENTED")
    artifact = response.body.get("artifact") if isinstance(response.body, dict) else None
    reference = str(artifact.get("id")) if isinstance(artifact, dict) and artifact.get("id") is not None else None
    ctx.record_outcome(permit, "delivered", response_status=response.status, remote_reference=reference)
