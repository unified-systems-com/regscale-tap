"""Exposure to Trust Center ingest record (req-regscale-payload).

One record per `fedramp_20x_vdr__vdr_exposure`, evaluated under the configured scheme or not (Q200b): a finding on one component in
one container under one owner, or, for a source exposure (fedramp_20x_vdr 0.5.16), one vulnerability on every binary of
one source package on one runner, whose record is derived from all its findings (its members). `build_record` is a pure function of what the run read, so the mapping is tested
without a grid. `read_grid` is the one place the grid is read, when the run starts: one-hop Gryphon queries joined
here, and the backed factors from `fedramp_20x_vdr` (never raw fields, `req-fedramp-20x-vdr-effective-7`).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re

from dataclasses import dataclass, field, replace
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
#: Why a closed exposure is not a fix, beside fedramp_20x_vdr's own `FINDING_DELETED` and `FINDING_UNLINKED`: its
#: finding is reported under a successor exposure (`req-fedramp-20x-vdr-supersession`).
SUPERSEDED = "superseded"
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
    #: `{"reason", "successors"}` when the exposure closed with no fix, as fedramp_20x_vdr's shared rule reads it
    #: (req-regscale-remediation-5): `superseded` with the successors' `external_id`s, sorted, or one of its two
    #: finding-gone reasons with no successors. None for an open exposure and for one that closed because it was fixed.
    closure: dict[str, Any] | None = None
    #: Every finding the exposure has an `EXPOSES_COMPLIANCE_FINDING` edge to, each read as its own `Finding` (whose
    #: exposure fields are unused), when there is more than one: a source exposure (req-regscale-payload-9). Empty means
    #: the exposure has one finding, this one. With members, this Finding's own finding fields are the representative's.
    members: tuple[Finding, ...] = ()


@dataclass(frozen=True)
class Merged:
    """The per-finding values of one exposure's record, derived from all its members (req-regscale-payload-9, -10)."""

    representative: Finding
    is_open: bool
    first_detected_at: str | None
    vulnerabilities: tuple[dict[str, Any], ...]
    finding_ids: tuple[str, ...]
    #: `{"withdrawn_at", "reason"}` when every member is withdrawn, else None (req-regscale-remediation-3, -4).
    withdrawal: dict[str, str | None] | None


def _instant(value: str) -> _dt.datetime:
    """An ISO 8601 time as an aware datetime, so `Z` and `+00:00` forms compare as instants, not as strings."""
    at = _dt.datetime.fromisoformat(value)
    return at if at.tzinfo is not None else at.replace(tzinfo=_dt.UTC)


def representative(members: tuple[Finding, ...]) -> Finding:
    """The member that speaks for the record's text: detected earliest, a member with no time after any with one,
    ties to the lower entity id; a member with no identity only when no member has one."""
    if len(members) == 1:
        return members[0]
    return min(
        members,
        key=lambda m: (
            not (m.source and m.source_key),
            m.first_detected_at is None,
            _instant(m.first_detected_at) if m.first_detected_at else _dt.datetime.min.replace(tzinfo=_dt.UTC),
            m.entity_id,
        ),
    )


def merge(finding: Finding) -> Merged:
    """Every per-finding value the record carries, from every member, each by its conservative rule (spec
    req-regscale-payload, "A source exposure is one record for all its findings"). One member gives that member's own."""
    members = finding.members or (finding,)
    if len(members) == 1:
        # One finding: its own values, exactly as before source exposures (no time is parsed, so none can fail to).
        (only,) = members
        return Merged(
            representative=only,
            is_open=finding.exposure_status != "closed" and only.status not in _CLOSED_STATUSES,
            first_detected_at=only.first_detected_at or None,
            vulnerabilities=only.vulnerabilities,
            finding_ids=(only.entity_id,),
            withdrawal={"withdrawn_at": only.withdrawn_at, "reason": only.withdrawal_reason} if only.status == WITHDRAWN else None,
        )
    rep = representative(members)
    detected = [m.first_detected_at for m in members if m.first_detected_at]
    withdrawal: dict[str, str | None] | None = None
    if all(m.status == WITHDRAWN for m in members):
        times = [m.withdrawn_at for m in members]
        if all(times):
            last = max(members, key=lambda m: (_instant(m.withdrawn_at or ""), m.entity_id))
            withdrawal = {"withdrawn_at": last.withdrawn_at, "reason": last.withdrawal_reason}
        else:
            reasons = {m.withdrawal_reason for m in members}
            withdrawal = {"withdrawn_at": None, "reason": reasons.pop() if len(reasons) == 1 else None}
    return Merged(
        representative=rep,
        is_open=finding.exposure_status != "closed" and any(m.status not in _CLOSED_STATUSES for m in members),
        first_detected_at=min(detected, key=_instant) if detected else None,
        vulnerabilities=tuple(v for m in members for v in m.vulnerabilities),
        finding_ids=tuple(sorted(m.entity_id for m in members)),
        withdrawal=withdrawal,
    )


@dataclass(frozen=True)
class Records:
    """What a run sends, and how many selected findings it could not send."""

    records: list[dict[str, Any]]
    unsendable: int
    selected: int
    #: Closed exposures whose deleted finding could not be rebuilt from history: nothing was sent for them, so the
    #: destination still shows them open and the run is not complete (req-regscale-remediation-6).
    unrebuilt: int = 0


def build_record(finding: Finding, *, source: str, vdr_scheme: str, unscored_severity: str) -> dict[str, Any] | None:
    """The ingest record for one exposure, or None when it cannot be sent (no first-seen time)."""
    merged = merge(finding)
    if not merged.first_detected_at:
        return None  # ingest requires first_seen_at, and TAP never invents it (req-regscale-payload-6)
    rep = merged.representative
    external_id = exposure_external_id(finding.exposure_key)
    scores = [float(v["cvss_score"]) for v in merged.vulnerabilities if v.get("cvss_score") is not None]
    if scores:
        severity, basis = severity_for_score(max(scores)), "cvss"
    else:
        severity, basis = unscored_severity, "unscored"
    record: dict[str, Any] = {
        "source": source,
        "external_id": external_id,
        "title": _title(rep, finding.place, external_id),
        "severity": severity,
        "first_seen_at": merged.first_detected_at,
        # An exposure whose findings are all resolved or withdrawn, or that stopped (the container gone), is remediated,
        # so it leaves Trust Center's open list; one open member keeps it open (req-regscale-remediation, -payload-9;
        # withdrawn: George, Q56 option i).
        "status": "open" if merged.is_open else "remediated",
        "detection_method": "scan",
        "detection_source": rep.source,
        "raw_payload": {
            "tap_finding_id": rep.entity_id,
            "vdr_scheme": vdr_scheme,
            "severity_basis": basis,
            "exposure": {f: finding.exposure_key.get(f, "") for f in EXPOSURE_KEY_FIELDS},
        },
    }
    if len(merged.finding_ids) > 1:
        record["raw_payload"]["tap_finding_ids"] = list(merged.finding_ids)  # a source exposure names every member
    if merged.withdrawal is not None:
        # Why it closed, since Trust Center has no closed-but-not-remediated status: the producer's time and reason, as
        # stored. A time nobody observed is sent as null, never replaced by another (req-regscale-remediation-3, -4).
        record["raw_payload"]["withdrawal"] = merged.withdrawal
    if finding.closure is not None:
        # The same gap for a closed exposure nothing fixed: it is sent `remediated`, the only closed status ingest
        # has, and the record says why it is not a fix (req-regscale-remediation-5; George, Q458 a).
        record["raw_payload"]["closure"] = finding.closure
    if rep.description:
        record["description"] = rep.description
    # Trust Center stores an omitted factor as false (observed on the field box, 2026-11-29), the opposite of TAP's
    # worst-case reading of an unset one. So a factor no analysis record covers is sent as the worst case, true, and
    # the record says so; a record's value is sent as it is (req-regscale-payload-5).
    basis: dict[str, str] = {}
    for factor in ("likely_exploitable", "internet_reachable"):
        value = getattr(finding, factor)
        record[factor] = True if value is None else value
        basis[factor] = "worst_case_unset" if value is None else "record"
    record["raw_payload"]["factor_basis"] = basis
    if finding.pain in _PAIN_RATING:
        record["pain_rating"] = _PAIN_RATING[finding.pain]  # a method's backed PAIN; unset stays unset (Trust Center: N5)
    cves: set[str] = set()
    for vuln in merged.vulnerabilities:
        for ident in [vuln.get("vuln_id"), *(vuln.get("aliases") or [])]:
            if isinstance(ident, str) and ident.startswith("CVE-"):
                cves.add(ident)
    if cves:
        record["cve_ids"] = sorted(cves)
    return record


def _title(finding: Finding, place: str, external_id: str) -> str:
    """The finding's name (else summary, else the id), with where this exposure runs when that is known."""
    base = finding.name or finding.summary or external_id
    return f"{base} [{place}]" if place else base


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

#: Every exposure, evaluated or not (George, Q200b): the exposures are the roster, as in fedramp_20x_vdr's Searches.
_EXPOSURES = (
    "MATCH " + _X + " "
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


def _member(row: dict[str, Any], vulns: dict[tuple[str, str], list[dict[str, Any]]]) -> Finding:
    """One finding of an exposure as read: its own fields and vulnerabilities (the exposure's are set by the caller)."""
    key = (row.get("source") or "", row.get("source_key") or "")
    status = row.get("status") or "open"
    return Finding(
        entity_id=str(row.get("entity_id") or ""),
        source=key[0],
        source_key=key[1],
        name=row.get("name") or "",
        summary=row.get("summary") or "",
        description=row.get("description") or "",
        status=status,
        first_detected_at=_wire_time(row.get("first_detected_at")),
        likely_exploitable=None,
        internet_reachable=None,
        vulnerabilities=tuple(vulns.get(key, ())) if all(key) else (),
        withdrawn_at=_wire_time(row.get("withdrawn_at")) if status == WITHDRAWN else None,
        withdrawal_reason=row.get("withdrawal_reason") if status == WITHDRAWN else None,
    )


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


def _closures(exposures: dict[str, dict[str, Any]], *, db_alias: str) -> dict[str, dict[str, Any]]:
    """`{exposure id: closure}` for every closed exposure that fedramp_20x_vdr's shared rule says nothing fixed.

    The rule is fedramp_20x_vdr's and is called, never re-derived (0.9: `superseded_exposures`,
    `finding_gone_exposures`): superseded first, as in its report, then the two finding-gone reasons under its own
    constants. Both read history, so the emitter's actor needs `grid.read_history`, which the emitter role holds.
    Nothing is read when no exposure is closed. A successor is named by its record's `external_id`, the name Trust
    Center holds it under; one this read did not return is left out.
    """
    from tap_plugin.fedramp_20x_vdr.supersession import (
        finding_gone_exposures,
        superseded_exposures,
    )

    closed = sorted(i for i, row in exposures.items() if (row.get("exposure_status") or "open") == "closed")
    if not closed:
        return {}

    def external_id(exposure_id: str) -> str:
        return exposure_external_id({f: str(exposures[exposure_id].get(f) or "") for f in EXPOSURE_KEY_FIELDS})

    out: dict[str, dict[str, Any]] = {}
    superseded = superseded_exposures(db_alias=db_alias)
    for exposure_id in closed:
        if exposure_id in superseded:
            successors = sorted(external_id(str(s)) for s in superseded[exposure_id] if str(s) in exposures)
            out[exposure_id] = {"reason": SUPERSEDED, "successors": successors}
    for exposure_id, reason in finding_gone_exposures(db_alias=db_alias, closed=closed).items():
        out.setdefault(str(exposure_id), {"reason": reason, "successors": []})
    return out


#: The finding fields a record is built from, read from a deleted finding's last history version.
_FINDING_FIELDS = (
    "source", "source_key", "name", "summary", "description", "status", "first_detected_at", "withdrawn_at", "withdrawal_reason",
)


class GridFindings(list[Finding]):
    """What `read_grid` returns: the findings to send, and what it could not rebuild.

    `unrebuilt` names each closed exposure whose finding was deleted and whose record could not be rebuilt from
    history, as `{"exposure_id", "external_id"}`: nothing is sent for it, and the run report names it
    (req-regscale-remediation-6).
    """

    unrebuilt: tuple[dict[str, str], ...] = ()


def _deleted_findings(exposures: dict[str, dict[str, Any]], deleted: list[str]) -> dict[str, dict[str, Any]]:
    """`{exposure id: finding row}` for the exposures of `deleted` whose deleted finding history still holds.

    The row is the finding's last history version, which is the one it was deleted at (George, Q479 b). The edge to a
    deleted finding is gone and no instant is known at which it stood, so the finding is found by the identity the
    exposure keeps in its own key: it existed when the exposure was created, so it is among the findings as they
    stood then (`tap_grid.history.nodes_as_of`), read as one deleted since. One listing answers every exposure whose
    finding still stood at its instant, so the listings are taken newest instant first and stop when no exposure is
    left. Then one many-subject read (`timelines`) gives each finding's last version. An exposure not in the answer
    has no finding history to rebuild from. Needs `grid.read_history`.
    """
    from tap_grid.history import nodes_as_of, timelines

    def identity(row: dict[str, Any]) -> tuple[str, str]:
        return str(row.get("finding_source") or ""), str(row.get("finding_source_key") or "")

    created = timelines(deleted).timelines
    pending = {i: created[i].first.recorded_at for i in deleted if i in created and created[i].first and all(identity(exposures[i]))}
    finding_of: dict[str, str] = {}
    while pending:
        at = max(pending.values())
        listed = nodes_as_of(FINDING_TYPE, as_of=at, fields=["source", "source_key"])
        gone = {
            (str(n.values.get("source") or ""), str(n.values.get("source_key") or "")): str(n.entity_id)
            for n in listed.rows
            if n.retired_since
        }
        for exposure_id, instant in list(pending.items()):
            found = gone.get(identity(exposures[exposure_id]))
            if found:
                finding_of[exposure_id] = found
            if found or instant == at:
                del pending[exposure_id]  # at its own instant an exposure's finding is listed or history has lost it
    last = timelines(sorted(set(finding_of.values())), fields=_FINDING_FIELDS).timelines if finding_of else {}
    out: dict[str, dict[str, Any]] = {}
    for exposure_id, finding_id in finding_of.items():
        entry = last[finding_id].last if finding_id in last else None
        if entry is not None:
            out[exposure_id] = {"exposure_id": exposure_id, "entity_id": finding_id, **{f: entry.values.get(f) for f in _FINDING_FIELDS}}
    return out


def _rebuild_deleted(
    exposures: dict[str, dict[str, Any]], closures: dict[str, dict[str, Any]], found_of: dict[str, list[dict[str, Any]]]
) -> tuple[dict[str, str], ...]:
    """Give each closed exposure whose finding was deleted a finding row rebuilt from history, in `found_of`.

    Its record is then built like any other and sent `remediated` with that reason (req-regscale-remediation-6;
    George, Q479 b). Returns the exposures that could not be rebuilt, as `GridFindings.unrebuilt` names them.
    """
    from tap_plugin.fedramp_20x_vdr.supersession import FINDING_DELETED

    deleted = sorted(i for i, c in closures.items() if c["reason"] == FINDING_DELETED and not found_of.get(i))
    rebuilt = _deleted_findings(exposures, deleted) if deleted else {}
    for exposure_id, row in rebuilt.items():
        found_of[exposure_id] = [row]
    return tuple(
        {
            "exposure_id": i,
            "external_id": exposure_external_id({f: str(exposures[i].get(f) or "") for f in EXPOSURE_KEY_FIELDS}),
        }
        for i in deleted
        if i not in rebuilt
    )


def read_grid(vdr_scheme: str, *, db_alias: str = "default") -> GridFindings:
    """Every exposure, open and closed, evaluated under `vdr_scheme` or not (George, Q200b), with its findings and their
    vulnerabilities.

    `vdr_scheme` is validated by the configuration schema to `[a-z0-9_.-]{1,64}`, and the read checks the same pattern
    itself rather than trust that validation ran. The factors sent are `fedramp_20x_vdr.evaluations.backed_factors`
    under the scheme: the two flags are the analysis resolutions and `pain` the scheme's method-backed level. A value
    nothing backs is sent as unset, which the record turns into the worst case, the same as TAP's own Searches; an
    exposure the scheme has not evaluated is therefore sent at the worst case.
    """
    if not _SCHEME.fullmatch(vdr_scheme):
        raise ValueError(f"vdr_scheme {vdr_scheme!r} is not [a-z0-9_.-]{{1,64}}")
    from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors

    vulns: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in _rows(_VULNERABILITIES):
        vulns.setdefault((row.get("source") or "", row.get("source_key") or ""), []).append(row)
    exposures = {str(row["exposure_id"]): row for row in _rows(_EXPOSURES) if row.get("exposure_id")}
    if not exposures:
        return GridFindings()
    # Every finding of an exposure, never one of them: a source exposure has an edge to each binary's finding
    # (fedramp_20x_vdr 0.5.16), and its record is derived from them all (req-regscale-payload-9).
    found_of: dict[str, list[dict[str, Any]]] = {}
    for row in _rows(_EXPOSED):
        if str(row.get("exposure_id")) in exposures:
            found_of.setdefault(str(row["exposure_id"]), []).append(row)
    containers = {str(row["exposure_id"]): row.get("name") or "" for row in _rows(_CONTAINERS)}
    owners = {str(row["exposure_id"]): row.get("name") or "" for row in _rows(_OWNERS)}
    # An exposure has one owner, so a host owner and a program owner never name the same exposure.
    owners.update({str(row["exposure_id"]): row.get("name") or "" for row in _rows(_HOST_OWNERS)})
    backed = backed_factors(sorted(exposures), scheme=vdr_scheme, db_alias=db_alias)
    closures = _closures(exposures, db_alias=db_alias)
    out = GridFindings()
    out.unrebuilt = _rebuild_deleted(exposures, closures, found_of)
    for exposure_id in sorted(exposures):
        exposure = exposures[exposure_id]
        if not found_of.get(exposure_id):
            continue  # an exposure with no finding edge names nothing that can be sent
        if not (exposure.get("finding_source") and exposure.get("finding_source_key")):
            continue  # its external_id is a digest of its own key; without the finding's identity two would collide
        rows_by_id = {str(row.get("entity_id") or ""): row for row in found_of[exposure_id]}  # one member per finding
        members = tuple(_member(rows_by_id[i], vulns) for i in sorted(rows_by_id))
        if not any(m.source and m.source_key for m in members):
            continue  # a finding with no identity cannot be named on the wire
        rep = representative(members)
        factors = backed.get(exposure_id) or {}
        place = " in ".join(p for p in (owners.get(exposure_id, ""), containers.get(exposure_id, "")) if p)
        out.append(
            replace(
                rep,
                likely_exploitable=factors.get("likely_exploitable"),
                internet_reachable=factors.get("internet_reachable"),
                exposure_key={f: str(exposure.get(f) or "") for f in EXPOSURE_KEY_FIELDS},
                exposure_status=exposure.get("exposure_status") or "open",
                place=place,
                pain=factors.get("pain"),
                closure=closures.get(exposure_id),
                members=members if len(members) > 1 else (),
            )
        )
    return out
