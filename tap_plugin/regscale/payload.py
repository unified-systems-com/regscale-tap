"""Exposure to Trust Center ingest record (req-regscale-payload).

One record per `fedramp_20x_vdr__vdr_exposure` evaluated under the configured scheme: a finding on one component in
one container under one owner. `build_record` is a pure function of what the run read, so the mapping is tested
without a grid. `read_grid` is the one place the grid is read, when the run starts: one-hop Gryphon queries joined
here, and the evaluation's backed factors from `fedramp_20x_vdr` (never its raw fields, `req-fedramp-20x-vdr-effective-7`).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re

from dataclasses import dataclass, field
from typing import Any

FINDING_TYPE = "compliance_core__compliance_finding"
EVALUATION_TYPE = "fedramp_20x_vdr__vdr_evaluation"
EXPOSURE_TYPE = "fedramp_20x_vdr__vdr_exposure"

#: The exposure's natural key (req-fedramp-20x-vdr-exposure), in order.
EXPOSURE_KEY_FIELDS: tuple[str, ...] = (
    "finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref",
)
#: A finding that left the open set (compliance_core 0.9.6 `req-compliance-core-finding-status`).
WITHDRAWN = "withdrawn"
_CLOSED_STATUSES = frozenset({"resolved", WITHDRAWN})
#: PAIN levels as Trust Center's `pain_rating` integer (N0..N5 -> 0..5).
_PAIN_RATING = {f"N{i}": i for i in range(6)}


def exposure_external_id(key: dict[str, str]) -> str:
    """The record's `external_id` for one exposure: a digest of its natural key, the same on every run and grid.

    The key itself can exceed ingest's 255 characters (a finding's `source_key` alone may be 512), so the id is the
    SHA-256 of the key's canonical JSON; the key travels readable in `raw_payload`.
    """
    canon = json.dumps({f: key.get(f, "") for f in EXPOSURE_KEY_FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "vdr-exposure:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()

#: CVSS v3.1 qualitative severity bands (FIRST.org), highest first.
_BANDS: tuple[tuple[float, str], ...] = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))

SEVERITIES = ("critical", "high", "medium", "low", "informational")


def severity_for_score(score: float) -> str:
    """The CVSS v3.1 qualitative band for `score` (0.0 is `informational`)."""
    for floor, band in _BANDS:
        if score >= floor:
            return band
    return "informational"


@dataclass(frozen=True)
class Finding:
    """One exposure as the run read it: its finding, where it runs, its evaluation's backed factors, its vulnerabilities."""

    entity_id: str
    source: str
    source_key: str
    name: str
    summary: str
    description: str
    status: str
    first_detected_at: str | None
    likely_exploitable: bool | None
    internet_reachable: bool | None
    vulnerabilities: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    exposure_key: dict[str, str] = field(default_factory=dict)
    exposure_status: str = "open"
    place: str = ""
    pain: str | None = None
    #: The finding's `withdrawn_at` and `withdrawal_reason` as compliance_core stores them (0.9.7): when and why its
    #: producer says it was withdrawn. Both None unless it is withdrawn; a withdrawn one may still have no time.
    withdrawn_at: str | None = None
    withdrawal_reason: str | None = None


@dataclass(frozen=True)
class Records:
    """What a run sends, and how many selected findings it could not send."""

    records: list[dict[str, Any]]
    unsendable: int
    selected: int


def build_record(finding: Finding, *, source: str, vdr_scheme: str, unscored_severity: str) -> dict[str, Any] | None:
    """The ingest record for one exposure, or None when it cannot be sent (no first-seen time)."""
    if not finding.first_detected_at:
        return None  # ingest requires first_seen_at, and TAP never invents it (req-regscale-payload-6)
    external_id = exposure_external_id(finding.exposure_key)
    scores = [float(v["cvss_score"]) for v in finding.vulnerabilities if v.get("cvss_score") is not None]
    if scores:
        severity, basis = severity_for_score(max(scores)), "cvss"
    else:
        severity, basis = unscored_severity, "unscored"
    record: dict[str, Any] = {
        "source": source,
        "external_id": external_id,
        "title": _title(finding, external_id),
        "severity": severity,
        "first_seen_at": finding.first_detected_at,
        # A resolved or withdrawn finding, or an exposure that stopped (the container gone), is remediated, so it
        # leaves Trust Center's open list (req-regscale-remediation; withdrawn: George, Q56 option i).
        "status": "remediated" if finding.status in _CLOSED_STATUSES or finding.exposure_status == "closed" else "open",
        "detection_method": "scan",
        "detection_source": finding.source,
        "raw_payload": {
            "tap_finding_id": finding.entity_id,
            "vdr_scheme": vdr_scheme,
            "severity_basis": basis,
            "exposure": {f: finding.exposure_key.get(f, "") for f in EXPOSURE_KEY_FIELDS},
        },
    }
    if finding.status == WITHDRAWN:
        # Why it closed, since Trust Center has no closed-but-not-remediated status: the producer's time and reason, as
        # stored. A time nobody observed is sent as null, never replaced by another (req-regscale-remediation-3).
        record["raw_payload"]["withdrawal"] = {"withdrawn_at": finding.withdrawn_at, "reason": finding.withdrawal_reason}
    if finding.description:
        record["description"] = finding.description
    # Trust Center stores an omitted factor as false (observed on the field box, 2026-11-29), the opposite of TAP's
    # worst-case reading of an unset one. So a factor nothing backs is sent as the worst case, true, and the record
    # says so; a backed value is sent as it is (req-regscale-payload-5).
    basis: dict[str, str] = {}
    for factor in ("likely_exploitable", "internet_reachable"):
        value = getattr(finding, factor)
        record[factor] = True if value is None else value
        basis[factor] = "worst_case_unset" if value is None else "backed"
    record["raw_payload"]["factor_basis"] = basis
    if finding.pain in _PAIN_RATING:
        record["pain_rating"] = _PAIN_RATING[finding.pain]  # a method's backed PAIN; unset stays unset (Trust Center: N5)
    cves: set[str] = set()
    for vuln in finding.vulnerabilities:
        for ident in [vuln.get("vuln_id"), *(vuln.get("aliases") or [])]:
            if isinstance(ident, str) and ident.startswith("CVE-"):
                cves.add(ident)
    if cves:
        record["cve_ids"] = sorted(cves)
    return record


def _title(finding: Finding, external_id: str) -> str:
    """The finding's name (else summary, else the id), with where this exposure runs when that is known."""
    base = finding.name or finding.summary or external_id
    return f"{base} [{finding.place}]" if finding.place else base


def build_records(findings: list[Finding], *, source: str, vdr_scheme: str, unscored_severity: str) -> Records:
    records: list[dict[str, Any]] = []
    unsendable = 0
    for finding in sorted(findings, key=lambda f: (f.source, f.source_key, exposure_external_id(f.exposure_key))):
        record = build_record(finding, source=source, vdr_scheme=vdr_scheme, unscored_severity=unscored_severity)
        if record is None:
            unsendable += 1
        else:
            records.append(record)
    return Records(records=records, unsendable=unsendable, selected=len(findings))


# --- The grid read (Gryphon) -------------------------------------------------------------------

_SCHEME = re.compile(r"[a-z0-9_.-]{1,64}")

_X = "(x:fedramp_20x_vdr__vdr_exposure)"

_EVALUATED = (
    "MATCH (e:fedramp_20x_vdr__vdr_evaluation)-[:EVALUATES_EXPOSURE__fedramp_20x_vdr]->" + _X + " "
    'WHERE e.data.scheme = "{scheme}" '
    "RETURN x.entity_id AS exposure_id, x.data.status AS exposure_status, "
    + ", ".join(f"x.data.{f} AS {f}" for f in EXPOSURE_KEY_FIELDS)
)

_EXPOSED = (
    "MATCH " + _X + "-[:EXPOSES_COMPLIANCE_FINDING__fedramp_20x_vdr]->(f:compliance_core__compliance_finding) "
    "RETURN x.entity_id AS exposure_id, f.entity_id AS entity_id, f.data.source AS source, "
    "f.data.source_key AS source_key, f.data.name AS name, f.data.summary AS summary, "
    "f.data.description AS description, f.data.status AS status, f.data.first_detected_at AS first_detected_at, "
    "f.data.withdrawn_at AS withdrawn_at, f.data.withdrawal_reason AS withdrawal_reason"
)

_CONTAINERS = "MATCH " + _X + "-[:RUNS_IN_CONTAINER__fedramp_20x_vdr]->(c) RETURN x.entity_id AS exposure_id, c.name AS name"

_OWNERS = (
    "MATCH " + _X + "-[:OWNED_BY_PROGRAM__fedramp_20x_vdr]->(p:computing_core__program) "
    "RETURN x.entity_id AS exposure_id, p.name AS name"
)

#: A host owns an exposure when no container runs it (owner_kind `host`, fedramp_20x_vdr 0.5.3): a VM finding.
_HOST_OWNERS = (
    "MATCH " + _X + "-[:OWNED_BY_HOST__fedramp_20x_vdr]->(h:computing_core__host) "
    "RETURN x.entity_id AS exposure_id, h.name AS name"
)

_VULNERABILITIES = (
    "MATCH (f:compliance_core__compliance_finding)-[:CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core]->"
    "(v:compliance_core__compliance_vulnerability) "
    "RETURN f.data.source AS source, f.data.source_key AS source_key, v.data.vuln_id AS vuln_id, "
    "v.data.aliases AS aliases, v.data.cvss_score AS cvss_score"
)


def _wire_time(value: Any) -> str | None:
    """A grid timestamp as the ISO 8601 string ingest's `date-time` takes; the grid returns a datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, _dt.datetime):
        return value.isoformat()
    return str(value)


class GridReadError(RuntimeError):
    """The grid answered in a shape the emitter does not understand; the run sends nothing."""


def _rows(query: str) -> list[dict[str, Any]]:
    from tap_grid.gryphon.executor import execute_gryphon_raw

    envelope = execute_gryphon_raw(query, {})
    rows = envelope.get("rows")
    if rows is None and envelope.get("nodes") == [] and envelope.get("edges") == []:
        rows = []  # a query matching nothing returns the bare empty envelope (as fedramp_20x_vdr observed)
    if not isinstance(rows, list):
        raise GridReadError(f"the Gryphon read did not return rows (keys: {sorted(envelope)})")
    return rows


def read_grid(vdr_scheme: str, *, db_alias: str = "default") -> list[Finding]:
    """Every exposure with an evaluation under `vdr_scheme`, open and closed, with its finding and vulnerabilities.

    `vdr_scheme` is validated by the configuration schema to `[a-z0-9_.-]{1,64}`. It goes inside the query's
    string literal, so the read checks the same pattern itself rather than trust that validation ran. The factors
    sent are the evaluation's backed values (`fedramp_20x_vdr.evaluations.backed_factors`): a value nothing backs is
    sent as unset, which Trust Center reads as the worst case, the same as TAP's own Searches.
    """
    if not _SCHEME.fullmatch(vdr_scheme):
        raise ValueError(f"vdr_scheme {vdr_scheme!r} is not [a-z0-9_.-]{{1,64}}")
    from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors

    vulns: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in _rows(_VULNERABILITIES):
        vulns.setdefault((row.get("source") or "", row.get("source_key") or ""), []).append(row)
    evaluated = {str(row["exposure_id"]): row for row in _rows(_EVALUATED.format(scheme=vdr_scheme)) if row.get("exposure_id")}
    if not evaluated:
        return []
    of_finding = {str(row["exposure_id"]): row for row in _rows(_EXPOSED) if str(row.get("exposure_id")) in evaluated}
    containers = {str(row["exposure_id"]): row.get("name") or "" for row in _rows(_CONTAINERS)}
    owners = {str(row["exposure_id"]): row.get("name") or "" for row in _rows(_OWNERS)}
    # An exposure has one owner, so a host owner and a program owner never name the same exposure.
    owners.update({str(row["exposure_id"]): row.get("name") or "" for row in _rows(_HOST_OWNERS)})
    backed = backed_factors(sorted(evaluated), scheme=vdr_scheme, db_alias=db_alias)

    out: list[Finding] = []
    for exposure_id in sorted(evaluated):
        exposure, finding = evaluated[exposure_id], of_finding.get(exposure_id)
        if finding is None:
            continue  # an exposure with no finding edge names nothing that can be sent
        if not (exposure.get("finding_source") and exposure.get("finding_source_key")):
            continue  # its external_id is a digest of its own key; without the finding's identity two would collide
        key = (finding.get("source") or "", finding.get("source_key") or "")
        if not all(key):
            continue  # a finding with no identity cannot be named on the wire
        factors = backed.get(exposure_id) or {}
        status = finding.get("status") or "open"
        finding_id = str(finding.get("entity_id") or "")
        place = " in ".join(p for p in (owners.get(exposure_id, ""), containers.get(exposure_id, "")) if p)
        out.append(
            Finding(
                entity_id=finding_id,
                source=key[0],
                source_key=key[1],
                name=finding.get("name") or "",
                summary=finding.get("summary") or "",
                description=finding.get("description") or "",
                status=status,
                first_detected_at=_wire_time(finding.get("first_detected_at")),
                likely_exploitable=factors.get("likely_exploitable"),
                internet_reachable=factors.get("internet_reachable"),
                vulnerabilities=tuple(vulns.get(key, ())),
                exposure_key={f: str(exposure.get(f) or "") for f in EXPOSURE_KEY_FIELDS},
                exposure_status=exposure.get("exposure_status") or "open",
                place=place,
                pain=factors.get("pain"),
                withdrawn_at=_wire_time(finding.get("withdrawn_at")) if status == WITHDRAWN else None,
                withdrawal_reason=finding.get("withdrawal_reason") if status == WITHDRAWN else None,
            )
        )
    return out
