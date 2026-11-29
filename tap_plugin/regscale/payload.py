"""Finding to Trust Center ingest record (req-regscale-payload).

`build_record` is a pure function of what the run read, so the mapping is tested without a grid.
`read_grid` is the one place the grid is read: two Gryphon queries, made when the run starts.
"""

from __future__ import annotations

import datetime as _dt
import re

from dataclasses import dataclass, field
from typing import Any

FINDING_TYPE = "compliance_core__compliance_finding"
EVALUATION_TYPE = "fedramp_20x_vdr__vdr_evaluation"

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
    """One finding as the run read it: the finding, its evaluation under the scheme, and its vulnerabilities."""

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


@dataclass(frozen=True)
class Records:
    """What a run sends, and how many selected findings it could not send."""

    records: list[dict[str, Any]]
    unsendable: int
    selected: int


def build_record(finding: Finding, *, source: str, vdr_scheme: str, unscored_severity: str) -> dict[str, Any] | None:
    """The ingest record for one finding, or None when it cannot be sent (no first-seen time)."""
    if not finding.first_detected_at:
        return None  # ingest requires first_seen_at, and TAP never invents it (req-regscale-payload-6)
    external_id = f"{finding.source}:{finding.source_key}"
    scores = [float(v["cvss_score"]) for v in finding.vulnerabilities if v.get("cvss_score") is not None]
    if scores:
        severity, basis = severity_for_score(max(scores)), "cvss"
    else:
        severity, basis = unscored_severity, "unscored"
    record: dict[str, Any] = {
        "source": source,
        "external_id": external_id,
        "title": finding.name or finding.summary or external_id,
        "severity": severity,
        "first_seen_at": finding.first_detected_at,
        "status": "remediated" if finding.status == "resolved" else "open",
        "detection_method": "scan",
        "detection_source": finding.source,
        "raw_payload": {"tap_finding_id": finding.entity_id, "vdr_scheme": vdr_scheme, "severity_basis": basis},
    }
    if finding.description:
        record["description"] = finding.description
    if finding.likely_exploitable is not None:
        record["likely_exploitable"] = finding.likely_exploitable
    if finding.internet_reachable is not None:
        record["internet_reachable"] = finding.internet_reachable
    cves: set[str] = set()
    for vuln in finding.vulnerabilities:
        for ident in [vuln.get("vuln_id"), *(vuln.get("aliases") or [])]:
            if isinstance(ident, str) and ident.startswith("CVE-"):
                cves.add(ident)
    if cves:
        record["cve_ids"] = sorted(cves)
    return record


def build_records(findings: list[Finding], *, source: str, vdr_scheme: str, unscored_severity: str) -> Records:
    records: list[dict[str, Any]] = []
    unsendable = 0
    for finding in sorted(findings, key=lambda f: (f.source, f.source_key)):
        record = build_record(finding, source=source, vdr_scheme=vdr_scheme, unscored_severity=unscored_severity)
        if record is None:
            unsendable += 1
        else:
            records.append(record)
    return Records(records=records, unsendable=unsendable, selected=len(findings))


# --- The grid read (Gryphon) -------------------------------------------------------------------

_SCHEME = re.compile(r"[a-z0-9_.-]{1,64}")

_EVALUATED = (
    "MATCH (e:fedramp_20x_vdr__vdr_evaluation)-[:EVALUATES_COMPLIANCE_FINDING__fedramp_20x_vdr]->"
    "(f:compliance_core__compliance_finding) "
    'WHERE e.data.scheme = "{scheme}" '
    "RETURN f.entity_id AS entity_id, f.data.source AS source, f.data.source_key AS source_key, "
    "f.data.name AS name, f.data.summary AS summary, f.data.description AS description, "
    "f.data.status AS status, f.data.first_detected_at AS first_detected_at, "
    "e.data.likely_exploitable AS likely_exploitable, e.data.internet_reachable AS internet_reachable"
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


def read_grid(vdr_scheme: str) -> list[Finding]:
    """Every finding with an evaluation under `vdr_scheme`, open and resolved, with its vulnerabilities.

    `vdr_scheme` is validated by the configuration schema to `[a-z0-9_.-]{1,64}`. It goes inside the query's
    string literal, so the read checks the same pattern itself rather than trust that validation ran.
    """
    if not _SCHEME.fullmatch(vdr_scheme):
        raise ValueError(f"vdr_scheme {vdr_scheme!r} is not [a-z0-9_.-]{{1,64}}")
    vulns: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in _rows(_VULNERABILITIES):
        vulns.setdefault((row.get("source") or "", row.get("source_key") or ""), []).append(row)
    findings: dict[tuple[str, str], Finding] = {}
    for row in _rows(_EVALUATED.format(scheme=vdr_scheme)):
        key = (row.get("source") or "", row.get("source_key") or "")
        if not all(key):
            continue  # a finding with no identity cannot be named on the wire
        findings[key] = Finding(
            entity_id=str(row.get("entity_id") or ""),
            source=key[0],
            source_key=key[1],
            name=row.get("name") or "",
            summary=row.get("summary") or "",
            description=row.get("description") or "",
            status=row.get("status") or "open",
            first_detected_at=_wire_time(row.get("first_detected_at")),
            likely_exploitable=row.get("likely_exploitable"),
            internet_reachable=row.get("internet_reachable"),
            vulnerabilities=tuple(vulns.get(key, ())),
        )
    return list(findings.values())
