"""A docs-faithful fake of RegScale Trust Center's VDR findings ingest API.

Pure stdlib (wsgiref + json + threading). It is the test double the TAP
``regscale`` emitter plugin sends to. Every behaviour cites the part of the
Trust Center OpenAPI 3.0.3 document ("Trust Center API" 1.0.0) it comes from,
as ``# schema: <path or component>``. Where the document is silent the fake
either does nothing or refuses loudly; it never guesses quietly.

Endpoints served
----------------
* ``POST /api/v1/fedramp/20x/systems/{system_id}/vdr/findings/ingest/``
  (operationId ``api_v1_fedramp_20x_systems_vdr_findings_ingest_create``)
* ``GET  /api/v1/fedramp/20x/systems/{system_id}/vdr/findings/``
  (operationId ``api_v1_fedramp_20x_systems_vdr_findings_retrieve``).
  The schema has NO single-finding GET; ``/vdr/findings/{id}/`` documents only
  PATCH. A single finding is read with the documented ``?id=`` filter
  ("Narrow the list to one finding.").

UNDOCUMENTED — verify on the field box
--------------------------------------
Nothing below is implemented as a guess; each item is either left out or the
fake makes a placeholder choice marked ``# UNDOCUMENTED:`` in the code.

1. Closing / remediating a finding via ingest. The ingest operation says only:
   "Each record must include ``source``, ``external_id``, ``title``,
   ``severity``, ``first_seen_at``. Idempotent on ``(source, external_id)``."
   and the request items are ``{"type": "object", "additionalProperties": {}}``.
   It names no ``status`` / ``remediated_at`` ingest field and says nothing
   about absence from a batch closing a finding. The only related text is on
   ``PATCH .../vdr/findings/{id}/``: "Scanners own detection via re-ingest;
   this PATCH is for the human-driven statuses — triage (evaluating /
   remediating), risk acceptance, false positive, or a manual remediated.
   Stamps evaluated_at / remediated_at via
   :func:`fedramp.services.vdr.set_finding_status`." So the fake does NOT
   apply ``status``, ``remediated_at`` or ``evaluated_at`` from an ingest
   record (they are recorded as unapplied), and absence never closes anything.
2. Whether ingest enforces the per-field types/enums of ``VDRFindingResponse``
   (the fake rejects violations; the real one might coerce or ignore them),
   and whether an explicit ``null`` or ``""`` counts as a missing required
   field (the fake rejects absent or ``null``, accepts ``""``).
3. What happens to unknown fields beyond being accepted
   (``additionalProperties: {}``). The fake records them verbatim in
   ``ingest_log``; it does not invent where (if anywhere) they surface.
4. Whether a gap-fill record for a privileged source may CREATE a finding.
   The fake reads "they only filled blank fields" literally: a new finding has
   only blank fields, so it is created and its index listed in
   ``gap_fill_only``. Which values count as "blank" (fake: None, "", [], {}).
5. Re-send semantics: whether ``updated_at``/``last_seen_at`` move on an
   unchanged re-send (fake: no), whether fields omitted from a re-send are
   kept (fake: kept), and ``last_seen_at`` on create when absent (fake: copies
   ``first_seen_at``, since the response requires it).
6. Status codes the ingest operation does not list (it documents only 202):
   missing/invalid key (fake 401, per ``PolicyApiErrorEnvelope`` "authentication
   (401)"), malformed body (fake 400), missing ``X-Tenant-Schema`` on a shared
   host or an unknown tenant (fake 404), non-JSON media types (fake 415), and
   the order of auth vs. unknown-system checks (fake: auth first).
7. Initial values of server-derived response fields (``status`` "open", SLA
   states, ``evaluation_authority``, ``provenance``, ``regscale_url`` ...). The
   fake fills placeholders; only ``pain_rating`` = 5 is documented ("defaults
   to 5 until estimated").
8. Cross-source dedup (``VdrAuthorityResponse.cross_source_dedup_enabled``,
   ``merge_threshold``) and the system's ``authority`` setting: not
   implemented; the fake dedups only on ``(source, external_id)``.
9. Ordering tie-breaks (only "Default: newest first seen first" is
   documented), ``since`` inclusivity, out-of-range ``page``, rate limits
   (429 exists in the document but not on these operations), batch size
   limits (413 likewise), key expiry, JWT/Bearer auth, the
   ``detection-runs`` and ``ingest/health`` endpoints. List filters other
   than ``id``, ``severity``, ``status``, ``since``, ``page``, ``page_size``
   return 501 from the fake.
"""

from __future__ import annotations

import contextlib
import copy
import datetime as _dt
import json
import re
import threading
import uuid
from dataclasses import dataclass, field
from socketserver import ThreadingMixIn
from typing import Any, Iterable, Iterator
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

__all__ = ["ApiKey", "FakeTrustCenter", "serve", "INGEST_SCOPE"]

# schema: components.schemas.IngestKeyListCreateRequest.properties.scope.enum
INGEST_SCOPE = "fedramp.vdr.write"  # OBSERVED (2026-11-29): the tenant API key purpose scope the findings ingest accepts

# schema: components.schemas.APIKey.properties.allowed_source.description
# "the key may ingest any source EXCEPT a privileged one ('regscale')"
DEFAULT_PRIVILEGED_SOURCES = frozenset({"regscale"})

# schema: paths./api/v1/fedramp/20x/systems/{system_id}/vdr/findings/ingest/.post.description
REQUIRED_FIELDS = ("source", "external_id", "title", "severity", "first_seen_at")

_BASE = r"^/api/v1/fedramp/20x/systems/(?P<system_id>[^/]+)/vdr/findings/"
_INGEST_RE = re.compile(_BASE + r"ingest/$")
_LIST_RE = re.compile(_BASE + r"$")
# schema: paths./api/v1/fedramp/20x/systems/{system_id}/vdr/publish/.post (201 VDRReportPublishResponse)
_PUBLISH_RE = re.compile(r"^/api/v1/fedramp/20x/systems/(?P<system_id>[^/]+)/vdr/publish/$")
# schema: paths./api/auth/profile/.get (200 Profile)
_PROFILE_PATH = "/api/auth/profile/"

# Field constraints copied from components.schemas.VDRFindingResponse.properties
# for the properties a record can carry (readOnly and server-derived ones are
# excluded). Tuple: (type, enum or None, maxLength or None, nullable, format).
_DT = "date-time"
_FIELDS: dict[str, tuple[str, tuple | None, int | None, bool, str | None]] = {
    "source": ("string", None, 64, False, None),
    "external_id": ("string", None, 255, False, None),
    "title": ("string", None, 512, False, None),
    "description": ("string", None, None, False, None),
    "severity": ("string", ("critical", "high", "medium", "low", "informational"), None, False, None),
    "detection_method": ("string", ("scan", "bug_bounty", "disclosure_program", "pen_test", "threat_intel",
                                    "incident", "control_test", "supply_chain", "assessment", "other"),
                         None, False, None),
    "detection_source": ("string", None, 128, False, None),
    "cve_ids": ("any", None, None, True, None),
    "raw_payload": ("any", None, None, True, None),
    "pain_rating": ("integer", (0, 1, 2, 3, 4, 5, None), None, True, None),
    "internet_reachable": ("boolean", None, None, True, None),
    "likely_exploitable": ("boolean", None, None, False, None),
    "kev_override": ("boolean", None, None, True, None),
    "kev_override_justification": ("string", None, None, False, None),
    "kev_override_evidence_uri": ("string", None, 2048, False, None),
    "kev_override_by": ("string", None, 150, False, None),
    "kev_override_at": ("string", None, None, True, _DT),
    "kev_alerted_at": ("string", None, None, True, _DT),
    "automatable": ("boolean", None, None, False, None),
    "detectability": ("string", ("", "low", "medium", "high"), None, False, None),
    "prevalence": ("string", ("", "isolated", "limited", "widespread"), None, False, None),
    "privilege_required": ("string", ("", "none", "user", "admin"), None, False, None),
    "proximate_vulnerabilities": ("string", None, None, False, None),
    "decision_justification": ("string", None, None, False, None),
    "decided_by": ("string", None, 128, False, None),
    "decided_at": ("string", None, None, True, _DT),
    "deviation_type": ("string", ("FP", "OR", "VD", ""), None, False, None),
    "disposition": ("string", None, 64, False, None),
    "assignee": ("string", None, 150, False, None),
    "comment": ("string", None, None, False, None),
    "affected_resource": ("string", None, 512, False, None),
    "resource_kind": ("string", ("machine", "application", "network", "identity", "data"), None, False, None),
    "projected_reduction_at": ("string", None, None, True, _DT),
    "projected_reduction_rating": ("integer", (0, 1, 2, 3, 4, 5, None), None, True, None),
    "first_seen_at": ("string", None, None, False, _DT),
    "last_seen_at": ("string", None, None, False, _DT),
    "lev_reason": ("string", None, None, False, None),
    "irv_source": ("string", None, None, False, None),
    "ssvc_technical_impact": ("string", ("", "total", "partial"), None, False, None),
    "epss_score": ("decimal", None, None, True, r"^-?\d{0,1}(?:\.\d{0,6})?$"),
    "vpr_score": ("decimal", None, None, True, r"^-?\d{0,3}(?:\.\d{0,1})?$"),
    "vdr_derivation": ("string", None, None, False, None),
    "pain_rating_seed": ("integer", (0, 1, 2, 3, 4, 5, None), None, True, None),
    "pain_rating_confirmed": ("boolean", None, None, False, None),
    "pain_rating_confirmed_by": ("string", None, 150, False, None),
    "pain_rating_confirmed_at": ("string", None, None, True, _DT),
    "regscale_ver_sla_due": ("string", None, None, True, _DT),
    "asset_count": ("integer", None, None, True, None),
    "regscale_synced_at": ("string", None, None, True, _DT),
    "regscale_ssp_id": ("integer", None, None, True, None),
    "asset_ip": ("string", None, 64, False, None),
    "asset_hostname": ("string", None, 255, False, None),
    "asset_mac": ("string", None, 64, False, None),
    "asset_cloud_id": ("string", None, 512, False, None),
    "asset_image_digest": ("string", None, 160, False, None),
    "evaluate_by": ("string", None, None, True, _DT),
    "remediate_by": ("string", None, None, True, _DT),
    "signed_evidence_hash": ("string", None, 128, False, None),
}

# UNDOCUMENTED: whether ingest may set these. The PATCH .../vdr/findings/{id}/
# description assigns them to the human-driven workflow ("Stamps evaluated_at /
# remediated_at via set_finding_status"), so the fake records but never applies them.
_LIFECYCLE_NOT_APPLIED = frozenset({"status", "evaluated_at", "remediated_at"})

# schema: VDRFindingsListResponse description "a flat array of at most 500 findings"
_FLAT_CAP = 500
# schema: list GET description "pass page/page_size (default 50)"
_DEFAULT_PAGE_SIZE = 50
_IMPLEMENTED_LIST_PARAMS = frozenset({"id", "severity", "status", "since", "page", "page_size"})


@dataclass(frozen=True)
class ApiKey:
    """A configured credential (schema: components.securitySchemes.apiKeyAuth)."""

    key: str
    # schema: APIKey.scope — "A scope ... is an extra grant required by the matching ingest endpoints"
    scope: str = INGEST_SCOPE
    # schema: APIKey.allowed_source — REG-29620 source binding; None/"" = unbound
    allowed_source: str | None = None
    # schema: components.parameters.XTenantSchema — "a tenant-bound credential naming a
    # different tenant is refused (403)"; None = not tenant-bound
    tenant_schema: str | None = None
    name: str = ""
    # schema: apiKeyAuth.description — "A key acts with its owner's role on every endpoint".
    owner_id: int | str = "u_1"  # OBSERVED (2026-11-29): a live profile id is an opaque string
    # schema: vdr/publish description — "CanManageContent permission"; whether the owner holds it.
    can_manage_content: bool = True


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_dt(value: str) -> _dt.datetime:
    parsed = _dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


def _blank(value: Any) -> bool:
    # UNDOCUMENTED: what "blank" means for gap_fill_only; the fake uses these.
    return value is None or value == "" or value == [] or value == {}


def _check_field(name: str, value: Any) -> str | None:
    """Validate one value against VDRFindingResponse.properties[name]; return an error or None."""
    typ, enum, max_len, nullable, fmt = _FIELDS[name]
    if typ == "any":
        return None
    if value is None:
        return None if nullable else f"{name}: may not be null"
    if typ == "string":
        if not isinstance(value, str):
            return f"{name}: must be a string"
        if max_len is not None and len(value) > max_len:
            return f"{name}: longer than {max_len} characters"
        if fmt == _DT:
            try:
                _parse_dt(value)
            except ValueError:
                return f"{name}: not an ISO 8601 date-time"
    elif typ == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{name}: must be an integer"
    elif typ == "boolean":
        if not isinstance(value, bool):
            return f"{name}: must be a boolean"
    elif typ == "decimal":
        if not isinstance(value, str) or not re.match(fmt, value):
            return f"{name}: not a decimal string matching {fmt}"
    if enum is not None and value not in enum:
        return f"{name}: {value!r} is not one of {list(enum)}"
    return None


class FakeTrustCenter:
    """WSGI app with an in-memory findings store.

    ``systems`` maps system_id -> system name (the ids that exist; anything else is 404).
    ``tenant_header`` is ``"required"`` (shared API host) or ``"ignored"`` (tenant's own domain).
    """

    def __init__(
        self,
        systems: dict[int, str] | Iterable[int],
        keys: Iterable[ApiKey],
        *,
        privileged_sources: Iterable[str] = DEFAULT_PRIVILEGED_SOURCES,
        tenant_schema: str = "acme_federal",
        tenant_header: str = "ignored",
        tenant_id: int = 1,
    ) -> None:
        if tenant_header not in ("required", "ignored"):
            raise ValueError("tenant_header must be 'required' or 'ignored'")
        self.systems = dict(systems) if isinstance(systems, dict) else {int(s): f"system-{s}" for s in systems}
        self.keys = {k.key: k for k in keys}
        self.privileged_sources = frozenset(privileged_sources)
        self.tenant_schema = tenant_schema
        self.tenant_header = tenant_header
        self.tenant_id = tenant_id
        self._lock = threading.Lock()
        self._store: dict[int, dict[tuple[str, str], dict[str, Any]]] = {s: {} for s in self.systems}
        self._next_id = 1
        # Fake-only inspection: every record as received, with its outcome.
        self.ingest_log: list[dict[str, Any]] = []
        # Fake-only: every request as (method, path), and every published report version.
        self.request_log: list[tuple[str, str]] = []
        self.published: list[dict[str, Any]] = []

    # ---- inspection helpers (Python side, not part of the API) ----
    def findings(self, system_id: int) -> list[dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(f) for f in self._store[system_id].values()]

    # ---- WSGI ----
    def __call__(self, environ, start_response):
        status, body = self._dispatch(environ)
        payload = json.dumps(body).encode()
        start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))])
        return [payload]

    @staticmethod
    def _error(code: int, machine: str, message: str):
        # schema: components.schemas.StandardErrorEnvelope / ErrorEnvelopeDetail
        # ({"error": {code, message, request_id}}); codes as seen in live probes
        # ("unauthorized", "not_found") and PolicyApiErrorBody ("permission_denied").
        reason = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                  405: "Method Not Allowed", 415: "Unsupported Media Type", 501: "Not Implemented"}[code]
        return f"{code} {reason}", {"error": {"code": machine, "message": message, "request_id": uuid.uuid4().hex}}

    def _dispatch(self, environ):
        path = environ.get("PATH_INFO", "")
        method = environ["REQUEST_METHOD"]
        with self._lock:
            self.request_log.append((method, path))
        m_ingest = _INGEST_RE.match(path)
        m_list = None if m_ingest else _LIST_RE.match(path)
        m_publish = None if (m_ingest or m_list) else _PUBLISH_RE.match(path)
        is_profile = path == _PROFILE_PATH
        if not (m_ingest or m_list or m_publish or is_profile):
            return self._error(404, "not_found", "Not found.")
        if (m_ingest or m_publish) and method != "POST" or (m_list or is_profile) and method != "GET":
            # schema: ingest/ documents only post; findings/ documents only get.
            return self._error(405, "method_not_allowed", f'Method "{method}" not allowed.')

        # schema: components.parameters.XTenantSchema — "Required when calling a shared API host".
        tenant_hdr = environ.get("HTTP_X_TENANT_SCHEMA")
        if self.tenant_header == "required":
            if not tenant_hdr:
                # UNDOCUMENTED: status for a shared-host call without X-Tenant-Schema; fake uses 404.
                return self._error(404, "not_found", "No tenant selected (X-Tenant-Schema required on this host).")
            if tenant_hdr != self.tenant_schema:
                # UNDOCUMENTED: status for an unknown tenant schema; fake uses 404.
                return self._error(404, "not_found", "Not found.")
        else:
            tenant_hdr = None  # configured as ignored: Host-based routing selects the one tenant.

        # schema: components.securitySchemes.apiKeyAuth (header X-API-Key)
        raw_key = environ.get("HTTP_X_API_KEY")
        key = self.keys.get(raw_key) if raw_key else None
        if raw_key is None:
            # UNDOCUMENTED: not listed on the operation; PolicyApiErrorEnvelope documents
            # "authentication (401)", and the live probe body is code "unauthorized".
            return self._error(401, "unauthorized", "Authentication credentials were not provided.")
        if key is None:
            # UNDOCUMENTED: invalid key status; fake follows the same 401.
            return self._error(401, "unauthorized", "Invalid API key.")
        # schema: components.parameters.XTenantSchema — tenant-bound credential naming a different tenant: 403
        if key.tenant_schema and key.tenant_schema != self.tenant_schema:
            return self._error(403, "permission_denied", "Credential is bound to a different tenant.")

        if is_profile:
            # schema: components.schemas.Profile — the key's owner. Only id and username are modelled.
            return "200 OK", {"id": key.owner_id, "username": f"user-{key.owner_id}"}
        try:
            system_id = int((m_ingest or m_list or m_publish).group("system_id"))
        except ValueError:
            system_id = None  # schema: path param system_id is {"type": "integer"}
        if m_ingest and key.scope != INGEST_SCOPE:
            # schema: apiKeyAuth.description — ingest endpoints "refuse a key whose scope is
            # absent or mismatched (403)"; scope enum from IngestKeyListCreateRequest.
            return self._error(403, "permission_denied", f"API key scope must be {INGEST_SCOPE}.")
        if system_id not in self.systems:
            # schema: PolicyApiErrorEnvelope — "non-disclosure (404)". UNDOCUMENTED: check order.
            return self._error(404, "not_found", "Not found.")

        if m_publish:
            if not key.can_manage_content:
                # schema: vdr/publish — CanManageContent permission; UNDOCUMENTED: status, fake uses 403.
                return self._error(403, "permission_denied", "You do not have permission to perform this action.")
            # schema: VDRReportPublishResponse. UNDOCUMENTED: what the report contains; the fake
            # records a version and the finding count only.
            with self._lock:
                version = {"id": len(self.published) + 1, "kind": "vdr", "system": system_id,
                           "finding_count": len(self._store[system_id])}
                self.published.append(version)
            return "201 Created", {"artifact": version, "schema_valid": True, "errors": [], "warnings": [],
                                   "unassigned_findings_excluded": 0, "unassigned_findings": 0}
        if m_ingest:
            return self._ingest(environ, system_id, key)
        return self._list(environ, system_id)

    # ---- POST .../vdr/findings/ingest/ ----
    def _ingest(self, environ, system_id: int, key: ApiKey):
        ctype = (environ.get("CONTENT_TYPE") or "").split(";")[0].strip()
        if ctype != "application/json":
            # UNDOCUMENTED (fake limitation): the schema also lists multipart/form-data and
            # x-www-form-urlencoded; the fake implements only application/json.
            return self._error(415, "unsupported_media_type", "Fake accepts application/json only.")
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
            body = json.loads(environ["wsgi.input"].read(length) or b"null")
        except (ValueError, UnicodeDecodeError):
            # UNDOCUMENTED: malformed-body status; fake uses 400.
            return self._error(400, "parse_error", "Malformed JSON.")
        # schema: VDRFindingsIngestRequest — {"findings": array of object}
        if not isinstance(body, dict) or not isinstance(body.get("findings"), list):
            # UNDOCUMENTED: status when 'findings' is absent or not a list; fake uses 400.
            return self._error(400, "validation_error", 'Body must be {"findings": [...]}.')

        accepted = created = 0
        rejected: list[dict[str, Any]] = []
        gap_fill_only: list[int] = []
        bound = key.allowed_source or None
        with self._lock:
            store = self._store[system_id]
            for index, record in enumerate(body["findings"]):
                outcome, error = self._ingest_one(store, system_id, record, bound)
                self.ingest_log.append({"system_id": system_id, "key": key.name or "unnamed-key", "index": index,
                                        "record": copy.deepcopy(record), "outcome": outcome, "error": error})
                if outcome == "rejected":
                    # schema: VDRIngestRejectedRecordResponse {index, error}
                    rejected.append({"index": index, "error": error})
                    continue
                accepted += 1  # schema: accepted — "Records ingested (created or updated)."
                if outcome.startswith("created"):
                    created += 1  # schema: created — "Accepted records that created a new finding."
                if outcome.endswith("gap_fill"):
                    gap_fill_only.append(index)  # schema: VDRFindingsIngestResponse.gap_fill_only
        # schema: ingest post responses.202 -> VDRFindingsIngestResponse
        return "202 Accepted", {"accepted": accepted, "created": created,
                                "rejected": rejected, "gap_fill_only": gap_fill_only}

    def _ingest_one(self, store, system_id: int, record: Any, bound: str | None):
        # schema: VDRFindingsIngestRequest.findings.items {"type": "object"}
        if not isinstance(record, dict):
            return "rejected", "record must be an object"
        # schema: ingest description "Each record must include source, external_id, title, severity, first_seen_at"
        missing = [f for f in REQUIRED_FIELDS if record.get(f) is None]
        if missing:
            return "rejected", f"missing required field(s): {', '.join(missing)}"
        # UNDOCUMENTED: that ingest enforces VDRFindingResponse field constraints.
        for name, value in record.items():
            if name in _FIELDS:
                err = _check_field(name, value)
                if err:
                    return "rejected", err
        source = record["source"]
        # schema: APIKey.allowed_source — "When set, every VDR ingest surface ... rejects a
        # record whose 'source' is not this value."
        if bound is not None and source != bound:
            return "rejected", f"source {source!r} is not permitted for this key (bound to {bound!r})"
        # schema: APIKey.allowed_source — unbound key + privileged source: "can never write
        # authoritatively (gap-fill only on the findings view)"; gap_fill_only description.
        gap_fill = bound is None and source in self.privileged_sources

        data = {k: v for k, v in record.items() if k in _FIELDS}
        # (unknown and lifecycle fields stay only in ingest_log; additionalProperties: {} accepts them)
        ident = (source, record["external_id"])  # schema: "Idempotent on (source, external_id)"
        existing = store.get(ident)
        now = _now()
        if existing is None:
            finding = self._new_finding(system_id, now)
            finding.update(data)
            if "last_seen_at" not in data:
                finding["last_seen_at"] = data["first_seen_at"]  # UNDOCUMENTED: see docstring item 5
            finding["detection_source"] = finding["detection_source"] or ""
            finding["provenance"]["scanner"] = finding["detection_source"]
            store[ident] = finding
            return ("created_gap_fill" if gap_fill else "created"), None
        changed = False
        for k, v in data.items():
            if gap_fill and not _blank(existing.get(k)):
                continue  # schema: gap_fill_only — "they only filled blank fields"
            if existing.get(k) != v:
                existing[k] = v
                changed = True
        if changed:
            existing["updated_at"] = now  # UNDOCUMENTED: only moves on an actual change
        return ("updated_gap_fill" if gap_fill else "updated"), None

    def _new_finding(self, system_id: int, now: str) -> dict[str, Any]:
        """A VDRFindingResponse with every property present (required list honoured)."""
        fid = self._next_id
        self._next_id += 1
        f: dict[str, Any] = {}
        for name, (typ, _enum, _ml, nullable, _fmt) in _FIELDS.items():
            f[name] = None if nullable else {"string": "", "boolean": False, "integer": 0}.get(typ)
        f.update({
            "id": fid,
            "pain_rating": 5,  # schema: pain_rating — "defaults to 5 until estimated"
            # OBSERVED on the field box (2026-11-29): an omitted factor is stored false, not null. The plugin sends
            # an unbacked factor as true for this reason; the fake behaves as the service does so tests see it.
            "internet_reachable": False, "likely_exploitable": False,
            # UNDOCUMENTED placeholders for server-derived fields:
            "status": "open", "evaluated_at": None, "remediated_at": None,
            "evaluation_sla_state": "on_track", "remediation_sla_state": "on_track",
            "resilience_design_ids": [], "evaluation_authority": "trust_center",
            "regscale_url": None, "sla_due": None, "sla_due_source": "trust_center",
            "disposition_label": "", "status_history": [], "cve_ids": [], "raw_payload": {},
            "is_kev": False, "kev_due_date": None, "non_automatable_evidence_uri": "",
            "signed_evidence_url": "", "created_at": now, "updated_at": now,
            "tenant": self.tenant_id, "group": None, "system": system_id,
            # schema: VDRFindingProvenanceResponse (required fields)
            "provenance": {"system_id": system_id, "system_name": self.systems[system_id],
                           "regscale_ssp_id": None, "regscale_ssp_title": "", "scanner": ""},
        })
        return f

    # ---- GET .../vdr/findings/ ----
    def _list(self, environ, system_id: int):
        params = {k: v[-1] for k, v in parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True).items()}
        unimplemented = sorted(set(params) - _IMPLEMENTED_LIST_PARAMS)
        if unimplemented:
            return self._error(501, "not_implemented", f"Fake does not implement: {', '.join(unimplemented)}")
        with self._lock:
            rows = [copy.deepcopy(f) for f in self._store[system_id].values()]
        try:
            if "id" in params:  # schema: param id — "Narrow the list to one finding."
                rows = [r for r in rows if r["id"] == int(params["id"])]
            if "severity" in params:  # schema: param severity enum
                rows = [r for r in rows if r["severity"] == params["severity"]]
            if "status" in params:  # schema: "One status, or a comma-separated list matching any of them."
                wanted = set(params["status"].split(","))
                rows = [r for r in rows if r["status"] in wanted]
            if "since" in params:  # schema: "ISO 8601; findings updated since then." UNDOCUMENTED: inclusive
                since = _parse_dt(params["since"])
                rows = [r for r in rows if _parse_dt(r["updated_at"]) >= since]
            page = int(params["page"]) if "page" in params else None
            page_size = int(params["page_size"]) if "page_size" in params else None
        except ValueError:
            return self._error(400, "validation_error", "Bad query parameter.")  # UNDOCUMENTED status
        # schema: param ordering — "Default: newest first seen first." UNDOCUMENTED: tie-break by id desc
        rows.sort(key=lambda r: (_parse_dt(r["first_seen_at"]), r["id"]), reverse=True)
        if page is None and page_size is None:
            # schema: VDRFindingsListResponse oneOf[1] — flat array of at most 500 findings
            return "200 OK", rows[:_FLAT_CAP]
        page = page or 1
        page_size = page_size or _DEFAULT_PAGE_SIZE
        start = (page - 1) * page_size
        # schema: VDRFindingsPageResponse {count, page, page_size, results}
        return "200 OK", {"count": len(rows), "page": page, "page_size": page_size,
                          "results": rows[start:start + page_size]}

    @contextlib.contextmanager
    def serve(self) -> Iterator[str]:
        with serve(self) as base_url:
            yield base_url


class _ThreadingServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass


@contextlib.contextmanager
def serve(app: FakeTrustCenter) -> Iterator[str]:
    """Serve ``app`` on 127.0.0.1 (loopback only) on an ephemeral port; yield the base URL."""
    httpd = make_server("127.0.0.1", 0, app, server_class=_ThreadingServer, handler_class=_QuietHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()
