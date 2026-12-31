# RegScale Plugin Specification

**`regscale` is a TAP emitter plugin. On a schedule, under a run configuration an operator creates and arms, it sends a TAP instance's FedRAMP 20x VDR findings to one RegScale Trust Center system, one ingest record per finding. It then asks Trust Center to publish its Vulnerability Detail Report from them.**

## Plugin Identity

| Field | Value |
| --- | --- |
| Slug | `regscale` |
| Display name | TAP RegScale |
| Description | Emits a TAP instance's FedRAMP 20x VDR findings to a RegScale Trust Center, one ingest record per finding, and has Trust Center publish its Vulnerability Detail Report. |
| Kind | Leaf plugin: reads compliance_core findings and vulnerabilities and fedramp_20x_vdr evaluations; consumed by any product line that reports VDR to RegScale. Ships one emitter and no TAP-managed types. |

This plugin ships no TAP-managed types, so it has no default dimensions.

## Philosophy

RegScale's Trust Center is the government-facing face of a FedRAMP 20x offering: its VDR posture, its Vulnerability Detail Report and its VDR submission package are all built from findings it holds. TAP already holds those findings, along with their VDR evaluations. This plugin moves them across, and that is all it does.

What it deliberately does not do:

- **Decide anything RegScale decides.** Risk acceptance, false positives, deviations, PAIN confirmation and triage stay in RegScale's own workflow. This plugin sends what TAP observed and evaluated, and never reads a decision back.
- **Build the FedRAMP CR26 documents.** TAP building its own VDR documents is the VDR export in `fedramp_20x_vdr`. Here Trust Center publishes its own report from the findings it ingested.
- **Talk to RegScale Core.** v0 is Trust Center only. A Core adapter is Backlog.
- **Bring a transport into core.** The plugin brings its own HTTP client (`req-tap-cares-v0-emitter-16`).

**Three states, never two.** An unset VDR factor reaches Trust Center as TAP's worst case, never as a guessed better value. Trust Center stores an omitted `likely_exploitable` or `internet_reachable` as `false` (observed on the field box, 2026-11-29), the opposite of TAP's reading, so a factor no analysis record covers is sent as `true` and its record says it was unset (`raw_payload.factor_basis`). An exposure no method has evaluated is still sent, at the worst case (George, Q200b), so it is never missing from Trust Center and its closure is sent when it closes. An omitted `pain_rating` is stored as 5, already the worst case, so an unset PAIN is omitted. A finding that has no CVSS score is sent at the severity its configuration names for unscored findings, and its record says the severity was unscored (`req-regscale-payload`). The fake implements only what the Trust Center schema documents. Everything else is listed as unverified until the field box confirms it.

**Provenance markers.** *Documented* claims come from Trust Center's OpenAPI 3.0.3 schema, read 2026-11-24 to 2026-11-28 from `https://api.trust.regscale.com/api/v1/schema/`. *Designed* claims are this spec's choices. Nothing here has been *observed* against a live Trust Center yet; the field-box check is `req-regscale-remediation-2`.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Findings Reach The Trust Center | Every exposure TAP holds is in the Trust Center system after a run, with its title, severity, first-seen time, status and VDR factors; one the configured scheme has not evaluated is sent at the worst case. |
| 2 | Idempotent And Closing | Re-sending an unchanged finding creates nothing. A finding TAP has seen resolved is sent as remediated. |
| 3 | Operator-Owned Destination | Nothing is sent until an operator has created the run configuration and armed it, and any change to it disarms it again. |
| 4 | Proven Before The Field | A docs-faithful fake carries the whole cycle in tests, and the gaps in the docs are named. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | --- | --- |
| req-regscale-emitter | [The Emitter](#the-emitter) | In Development | One configurable emitter, `regscale:trust_center_vdr`, on core's emitter primitive. |
| req-regscale-credential | [The Credential](#the-credential) | Implemented | One envelope kind holding the key, base URL, optional CA and optional tenant header; the account is confirmed at run start. |
| req-regscale-configuration | [The Run Configuration](#the-run-configuration) | In Development | System id, source value, VDR scheme, whether to publish, and the severity for unscored findings, at schema version 1. |
| req-regscale-payload | [Finding To Ingest Record](#finding-to-ingest-record) | Implemented | The mapping from a finding and its evaluation to one ingest record, with unset kept unset. |
| req-regscale-delivery | [Delivery](#delivery) | In Development | Record before send, one ingest request then one publish request per run, and the 202 mapped to an outcome. |
| req-regscale-report | [The Run Report](#the-run-report) | Implemented | One destination scope whose status agrees with the delivery outcome; a delivery that stops short is an error diagnostic and a normal return, never an exception. |
| req-regscale-remediation | [Closing Remediated Findings](#closing-remediated-findings) | In Development | A resolved finding is sent as remediated by ingest, and the field box confirms whether ingest honours it. |
| req-regscale-fake | [The Fake Trust Center](#the-fake-trust-center) | In Development | A pure-stdlib fake built from the schema, plus an end-to-end test run as an operator. |
| req-regscale-core-adapter | [RegScale Core Adapter](#regscale-core-adapter) | Backlog | The same findings sent to RegScale Core. |
| req-regscale-poam | [POA&M Ingest](#poam-ingest) | Backlog | Trust Center's `ingest.poam.write` scope. |
| req-regscale-batching | [Request Batching](#request-batching) | Backlog | Splitting the ingest into several requests, only once a measurement shows one request is too big. |

### The Emitter

----

RID: `req-regscale-emitter`

Status: `In Development`

One emitter, registered at app `ready()` with `register_emitter("trust_center_vdr", TrustCenterVdrEmitter, scope="regscale", name="Trust Center VDR", description=...)`. It is configurable: an operator makes its run configuration under `cares.configure`, arms it under `cares.arm_emitters` and schedules it under `cares.schedule_emitters`. The plugin seeds no configuration and no schedule (`req-tap-cares-runconfig-not-configurable`).

Neither overlap is allowed. Two runs of one configuration would race each other's ingest and publish. Two configurations would normally point at different systems, but two that point at the same system would race the same way, and nothing in v0 needs that concurrency.

#### Implementation

- `tap_plugin/regscale/emitters/trust_center_vdr.py`: `class TrustCenterVdrEmitter(EmitterBase)` declaring, in its own body:
  - `EMITTER_VERSION = 1`;
  - `DEADLINE`: 10 minutes, approved for v0 (Q129). Its only measurement so far is the loopback fake: a full send of 94 playground findings took about 0.55 s (*observed*, 2026-11-28). The field box re-measures it against the real Trust Center before release, and a real run far below 10 minutes goes back to George as a proposed tighter value (`no-arbitrary-limits-without-asking`). The PR that sets it states the measurement;
  - `SECRET_KIND = "regscale_trust_center"` and `SECRET_SCHEMA = "tap_plugin.regscale:schemas/regscale_trust_center.schema.json"`;
  - `CONFIG_SCHEMA` and `CONFIG_SCHEMA_VERSION = 1` (`req-regscale-configuration`);
  - `OVERLAP_WITHIN_CONFIGURATION = False` and `OVERLAP_ACROSS_CONFIGURATIONS = False`.
- `tap_plugin/regscale/apps.py`: `RegscaleConfig.ready()` calls `register_emitter`.
- HTTP goes through `requests`, which TAP core already ships (George, Q126b: no new dependency), declared in `pyproject.toml`. Each request uses a `requests.Session` with `trust_env = False` and `allow_redirects=False`. When the envelope sets `ca_bundle`, the session verifies `https` against it alone, loaded in memory with `ssl.create_default_context(cadata=...)` and mounted through a `requests` `HTTPAdapter`; the bundle is never written to disk, so a killed run leaves no file behind (regscale-tap#20, the plugin storage standard).
- `on_abort` is not implemented. Trust Center has no delivery to undo, because an ingest is idempotent.
- The manifest declares `depends_on` `compliance_core` and `fedramp_20x_vdr` (vocabulary dependencies: the emitter reads their types), and `[fips] status = "compatible"`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-emitter-1 | Registers | Implemented | After app ready, `regscale:trust_center_vdr` is registered, and core's declaration check accepts the class. | |
| req-regscale-emitter-2 | No Overlap | Implemented | Both overlap declarations are `False` in the class's own body. | |
| req-regscale-emitter-3 | Seeds Nothing | Proposed | The plugin's GRIFT documents name no run configuration, `CONFIGURES` edge or schedule for the emitter. | |
| req-regscale-emitter-4 | Deadline Stated | Proposed | `DEADLINE` is set and its PR states the measurement it was sized from. | |
| req-regscale-emitter-5 | Unarmed Is Dry | Proposed | With the configuration unarmed, a run makes no request to Trust Center, and its job records `dry_run_reason` `unarmed`. | Core behaviour, proven against this emitter. |

### The Credential

----

RID: `req-regscale-credential`

Status: `Implemented`

One envelope kind, `regscale_trust_center`. Following `req-tap-cares-runconfig-credential-6`, it holds only what reaching and authenticating to the Trust Center needs. What to send, and to which system, is in the configuration.

Trust Center's `apiKeyAuth` scheme states that "A key acts with its owner's role on every endpoint", and that a purpose scope is an extra grant ingest endpoints require (*documented*). So the key is a tenant API key (Admin Dashboard → API Keys, or `POST /api/v1/auth/api-keys/`) with purpose scope `fedramp.vdr.write` for the findings ingest (observed on the field box, 2026-11-29: health, list, ingest and profile all answer), and an owner with the CanManageContent role when the configuration publishes. `ingest.vdr.write` is the scope of the other key family, write-only ingest keys, which this path refuses: they are accepted only by the `/v1/vulnerabilities/bulk` ingest service, which the schema names but does not document; building against it is a separate requirement. A tenant key acts with its owner's role elsewhere (`restrict_to_scope` exists only on ingest keys), so mint it under a dedicated service user with the smallest role the tenant allows. A key bound with `allowed_source` "rejects a record whose 'source' is not this value" (*documented*). That's why the configuration sends one source value.

At run start, before the first send and only when the run isn't a dry run (`ctx.dry_run` false; a dry run contacts nothing, regscale-tap#4), the emitter calls `GET /api/auth/profile/` and passes `ctx.confirm_account("<base_url host>:<tenant_schema or '-'>:<profile.id>")`. The profile id is opaque: a live Trust Center answers a non-numeric string (observed 2026-11-29), so an integer, or a string of identifier characters only (`[A-Za-z0-9._-]`, so it can't split the identity or carry control characters), is kept, and any answer that contains the key, or isn't one of those, is refused. The id is written into the identity type-tagged (JSON), so integer `1` and string `"1"` are different accounts. The tenant is part of the identity, because on a shared host a profile id is only unique within its tenant. A run whose key now belongs to another user than the series' previous run ends misconfigured without sending (`req-tap-cares-runconfig-credential-5`, `-6`).

#### Implementation

`tap_plugin/regscale/schemas/regscale_trust_center.schema.json` (JSON Schema 2020-12, `additionalProperties: false`):

| field | meaning |
| --- | --- |
| `api_key` | Required, non-empty. Sent as `X-API-Key`. A tenant API key with scope `fedramp.vdr.write`, owned by a dedicated minimal-role service user, bound with `allowed_source` to the configuration's `source`. |
| `base_url` | Required, `format: uri`, `https` scheme. The Trust Center API root, for example `https://api.trust.regscale.com`. |
| `ca_bundle` | Optional PEM text. When set, it is the only trust store, held in memory and never written to disk. |
| `tenant_schema` | Optional. Sent as `X-Tenant-Schema` on every request, for a shared host where authentication needs it. Absent means the header is not sent. |

**Self-test (George, Q128a).** `self_test(cls, config)` is the same profile call: one read-only request, no writes, bounded by core's `LIVE_CHECK_TIMEOUT_SECONDS`, as the house standard for self-tests sets (`spec-tap-cares-collector.md` § Live Check Boundary). A refused key is `misconfigured`, and an unreachable host or a timeout is `error`. Core runs it as phase 1 of every emission, dry runs included, and as the whole of a `--self-test` run. So a dry run makes exactly this one read and nothing else. The account check in `emit` stays separate, because `confirm_account` needs the run's context, and it's skipped in a dry run.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-credential-1 | Kind Declared | Implemented | `SECRET_KIND` and `SECRET_SCHEMA` resolve, and an envelope missing `api_key` or `base_url`, or with an extra key, fails validation before the emitter runs. | |
| req-regscale-credential-2 | Account Confirmed First | Implemented | The emitter calls `confirm_account` before its first `record_send`. A host, tenant or profile id different from the previous run's ends the run misconfigured, and no ingest is attempted. Two tenants on one host with the same profile id give different identities. | |
| req-regscale-credential-3 | Tenant Header Only When Set | Implemented | With `tenant_schema` absent, no request carries `X-Tenant-Schema`; with it set, every request does. | |
| req-regscale-credential-4 | Nothing Persisted | Implemented | No grid node, log line or attempt record contains `api_key`, including when the fake echoes the key back in a rejected record's `error` and in an error envelope's `message`. | Reflection through response text is the case to test. |
| req-regscale-credential-6 | CA Bundle Held In Memory | Implemented | With `ca_bundle` set, the client reaches a TLS server whose certificate the bundle holds, refuses one it does not hold, trusts nothing beyond the bundle, and writes no file: no temporary file is created and the temp directory is unchanged across a request. A bundle with no usable certificate is refused when the client is built. | regscale-tap#20 |

### The Run Configuration

----

RID: `req-regscale-configuration`

Status: `In Development`

What to send, and where in the Trust Center. Every field is required, and none is defaulted (`explicit-over-silent-defaults`).

#### Implementation

`CONFIG_SCHEMA`, version 1, form-safe, with no secret-typed fields:

| field | meaning |
| --- | --- |
| `system_id` | Integer, 1 or more. The Trust Center system the findings go to: `{system_id}` in the ingest path. |
| `source` | String, 1 to 64 characters of `[a-z0-9_.-]`. The `source` on every ingest record. It must equal the key's `allowed_source` when the key is bound. Changing it puts every finding in a new namespace, because Trust Center is idempotent on `(source, external_id)`. The findings sent under the old value stay open in Trust Center, and nothing here closes them. The editor description says so: to change the source, make a new configuration and close the old namespace in RegScale. |
| `vdr_scheme` | String, 1 to 64 characters, required with no default. The `fedramp_20x_vdr` evaluation scheme whose method-backed PAIN the records carry, for example `stackarmor`. It does not select which exposures are sent: every exposure is (Q200b). |
| `publish_report` | Boolean. Whether the run calls `vdr/publish` after a complete ingest (`req-regscale-delivery`). |
| `unscored_severity` | One of `critical`, `high`, `medium`, `low`, `informational`. The severity sent for a finding none of whose vulnerabilities has a CVSS score (`req-regscale-payload`). It is required and has no default: each configuration states how it reports an unknown. The editor description notes that `critical` matches TAP's worst-case reading of unset VDR factors. |

Migrations go in `CONFIG_MIGRATIONS = {2: step_1_to_2, ...}` when a later version needs one. Tests use core's `assert_config_schema` and `assert_migrates`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-configuration-1 | Schema Valid | Implemented | `assert_config_schema(TrustCenterVdrEmitter)` passes. | |
| req-regscale-configuration-2 | All Required | Implemented | A configuration missing any of the five fields, or with `unscored_severity` outside its five values, or with `system_id` below 1, is refused at save. | Core validates; the test proves the schema says so. |
| req-regscale-configuration-3 | An Edit Disarms | Proposed | Changing any field makes the next run `arm_stale`, with no request made. | Core behaviour, proven against this emitter. |

### Finding To Ingest Record

----

RID: `req-regscale-payload`

Status: `Implemented`

The records sent are one per `fedramp_20x_vdr__vdr_exposure` (a finding on one component in one container under one owner, `req-fedramp-20x-vdr-exposure`) whether or not it has a `fedramp_20x_vdr__vdr_evaluation` under the configured `vdr_scheme` (George, Q200b: "yes to all"; the open exposures are the roster, as in fedramp_20x_vdr's Searches and report, `req-fedramp-20x-vdr-deadlines-8`). An exposure the scheme has not evaluated is sent at the worst case: both factors `true` unless an analysis record covers it, and no `pain_rating`. A finding running in three containers is three records, never collapsed. Open and closed exposures are both sent: every open one is reported each period, and a closed one, or one whose finding resolved, is what closes it in Trust Center (`req-regscale-remediation`). The factors sent are `fedramp_20x_vdr`'s `backed_factors` under the scheme, never raw fields (`req-fedramp-20x-vdr-effective-7`): `likely_exploitable` and `internet_reachable` are its analysis resolutions (fedramp_20x_vdr 0.6.0, Q199 to Q202), the same under every scheme, and `pain` the scheme's method-backed level. The run reads the grid when it starts, and the record is a pure function of what it read.

**A source exposure is one record for all its findings** (fedramp_20x_vdr 0.5.16, `req-fedramp-20x-vdr-exposure-7`, George Q197; this plugin's reading, George Q205a, 2026-12-17). Where the grid states the source package of several installed binaries on one runner, fedramp_20x_vdr keeps one exposure per vulnerability for all of them, with an `EXPOSES_COMPLIANCE_FINDING` edge to each binary's finding. The exposure's key does not change, so its `external_id` is derived exactly as for any other exposure. Its **members** are every finding it has that edge to, resolved and withdrawn ones included (fedramp_20x_vdr keeps the edge to a finding that resolved, and removes the edge of a finding that moved to another open exposure). Every per-finding field of the record is derived from all the members, each by the conservative rule in the table below, and no member is left unread. An exposure with one member gives exactly the record it gave before 0.5.16. The rules, in short:

- **Open while any member is open.** The record is `open` unless the exposure is `closed` or every member is `resolved` or `withdrawn`. One binary's finding resolving never closes the vulnerability on the runner while another binary still has it. This is fedramp_20x_vdr's own reading (`req-fedramp-20x-vdr-exposure-collector-7`).
- **Detected at the earliest.** `first_seen_at` is the earliest `first_detected_at` of the members that have one: the vulnerability was on the runner from then, so its clock starts first (fedramp_20x_vdr reads the same for its clocks and report). The record is unsendable only when no member has one.
- **The worst score, every CVE.** Severity comes from the highest `cvss_score` among all the members' vulnerabilities, and `cve_ids` is the union of theirs. The severity is unscored only when no member's vulnerability has a score.
- **One member speaks for the text.** `title`, `description`, `detection_source` and `raw_payload.tap_finding_id` come from the **representative**: the member detected earliest (a member with no `first_detected_at` sorts after every one that has one; ties go to the lower entity id), the same finding fedramp_20x_vdr's clocks show. The members share one finding source (it is part of the exposure key), so `detection_source` is the same whichever member speaks.
- **Withdrawn only when every member is withdrawn** (`req-regscale-remediation-3`). Then `withdrawal.withdrawn_at` is the latest member's `withdrawn_at`, since the exposure ended when the last member left; it is null when any member's time is unknown, because then nobody knows which member left last. `withdrawal.reason` is that latest member's reason; when the times are not all known, it is the reason the members share, or null when they differ. With one member resolved and the rest withdrawn, at least one binary was fixed, so the record is `remediated` with no `withdrawal`.
- **The members named.** With more than one member, `raw_payload.tap_finding_ids` lists every member's entity id, sorted. With one, it is absent, so a one-member record is unchanged.

A member with no `source` or `source_key` still counts toward the status and `first_seen_at`, but has no vulnerabilities to read and is never the representative. An exposure none of whose members has both is not sent (`req-regscale-payload-2`: its `external_id` would not name a finding).

#### Implementation

`tap_plugin/regscale/payload.py`, `build_records(scheme) -> list[dict]`:

| ingest field | from |
| --- | --- |
| `source` | The configuration's `source`. |
| `external_id` | `vdr-exposure:` + the SHA-256 hex of the exposure's natural key as canonical JSON (sorted keys, no spaces). It never changes for an exposure, because Trust Center is idempotent on `(source, external_id)`. A digest, because the key can exceed ingest's 255 characters (a `source_key` alone may be 512); the key itself travels in `raw_payload.exposure`. |
| `title` | The representative finding's `name`, else its `summary`, else its `external_id`, followed by ` [<owner> in <container>]` from the names of the exposure's owning program and container when the exposure has them, or ` [<host>]` from the name of its owning host when a host owns it (`owner_kind` `host`, a finding on a VM with no container). |
| `description` | The representative finding's `description`, when not empty. |
| `severity` | From the highest `cvss_score` among the `CONCERNS_COMPLIANCE_VULNERABILITY` vulnerabilities of every member finding, in the CVSS v3.1 qualitative bands (FIRST.org: 9.0–10.0 `critical`, 7.0–8.9 `high`, 4.0–6.9 `medium`, 0.1–3.9 `low`, 0.0 `informational`). With no scored vulnerability, the configuration's `unscored_severity`, and `raw_payload.severity_basis` is `unscored`; otherwise it's `cvss`. |
| `first_seen_at` | The earliest `first_detected_at` among the member findings. An exposure none of whose members has one is not sent, and the run counts it as `unsendable` (see below). |
| `status` | `open` for an open exposure with at least one open member finding; `remediated` when the exposure is `closed` or every member is `resolved` or `withdrawn` (`req-regscale-remediation`). |
| `likely_exploitable` | The exposure's exploitability resolution (`req-fedramp-20x-vdr-exploitability`); `true`, the worst case, when no record covers it, because Trust Center stores an omitted value as `false`. |
| `internet_reachable` | The exposure's reachability resolution (`req-fedramp-20x-vdr-reachability`); `true` when no record covers it, for the same reason. |
| `pain_rating` | The scheme's method-backed `pain` as an integer (`N0`..`N5` → 0..5), set by a method such as `stackarmor_vdr`. Omitted when nothing backs it, and Trust Center then reads N5. |
| `cve_ids` | The `vuln_id` and the `aliases` of every member finding's vulnerabilities that begin `CVE-`, sorted and de-duplicated. Omitted when there are none. |
| `detection_method` | `scan`. |
| `detection_source` | The representative finding's `source` (every member's, since the exposure key holds it). |
| `raw_payload` | `{"tap_finding_id", "vdr_scheme", "severity_basis", "exposure", "factor_basis"}`: `tap_finding_id` is the representative's entity id, `exposure` holds the six key fields, and `factor_basis` says per factor whether the value came from an analysis `record` or is `worst_case_unset`. An exposure with more than one member adds `tap_finding_ids`, every member's id, sorted. An exposure whose members are all withdrawn adds `withdrawal`: `{"withdrawn_at", "reason"}` (`req-regscale-remediation-3`). A closed exposure that nothing fixed adds `closure`: `{"reason", "successors"}` (`req-regscale-remediation-5`). |

**Unsendable findings.** Ingest requires `first_seen_at`, and TAP never invents it (`req-compliance-core-finding-detection`). A finding with no `first_detected_at` is left out of the request. The run records how many were left out as the count `unsendable` (`req-regscale-delivery`).

**What is not linked.** The emission job carries no `EMITTED_PAYLOAD` edge per finding. A daily run over every finding would grow an edge per finding per run, and the counts on the attempt already say how many were sent.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-payload-1 | One Record Per Exposure | In Development | Every exposure with a finding gives one record, whether or not the configured scheme evaluated it: an exposure evaluated under `stackarmor`, one evaluated only under another scheme and one evaluated under none give three records under `vdr_scheme` `stackarmor`; one finding in two containers gives two records with different `external_id`s. | Per finding until 2026-11-29; per exposure by George's ruling (fedramp-20x-vdr-tap#46); every exposure, not only evaluated ones, by George, Q200b (2026-12-17), with the removal of `vdr_max`. |
| req-regscale-payload-2 | Stable External Id | Implemented | An exposure's `external_id` is the digest of its key, the same across runs and across a change to its title or status, and at most 255 characters for a 512-character `source_key`. | |
| req-regscale-payload-3 | Severity Bands | Implemented | Scores 9.0, 8.9, 7.0, 6.9, 4.0, 3.9, 0.1 and 0.0 give `critical`, `high`, `high`, `medium`, `medium`, `low`, `low`, `informational`. With two vulnerabilities, the higher score decides. | |
| req-regscale-payload-4 | Unscored Severity From The Configuration, Visibly | Implemented | With `unscored_severity` `critical`, a finding with no scored vulnerability is sent `critical`; with `medium`, it's sent `medium`. Either way, `raw_payload.severity_basis` is `unscored`. | |
| req-regscale-payload-5 | Unset Sent As The Worst Case, Records Sent As They Are | Implemented | An exposure no analysis record covers, and the scheme has not evaluated, gives a record with `likely_exploitable` and `internet_reachable` `true`, `factor_basis` saying `worst_case_unset`, and no `pain_rating`; a reachability record resolving `false` is sent `false` with basis `record`; a backed `pain` of `N3` is sent as `pain_rating` 3. | Trust Center stores an omitted factor as `false` (field box, 2026-11-29). Basis `backed` became `record` with fedramp_20x_vdr 0.6.0. |
| req-regscale-payload-7 | Backed Values Only | In Development | On a grid, a `pain` set on an evaluation without backing is not sent, and the same `pain` backed by a registered method is; the flags come only from analysis records. | Reads `fedramp_20x_vdr.evaluations.backed_factors`. |
| req-regscale-payload-8 | A Host Owner Names Its Host | Implemented | Two exposures of one finding owned by two hosts (`OWNED_BY_HOST`) give two records with different `external_id`s, each titled with its own host's name. | fedramp_20x_vdr 0.5.3 (fedramp-20x-vdr-tap#68, SAV-1). |
| req-regscale-payload-6 | No Invented First Seen | Implemented | A finding with no `first_detected_at` is not in the request and is counted as `unsendable`. A source exposure is unsendable only when none of its members has one. | |
| req-regscale-payload-9 | A Source Exposure Is Open While Any Member Is | Implemented | A source exposure with an `EXPOSES_COMPLIANCE_FINDING` edge to two findings, one `open` and one `resolved`, is sent `open`, whichever of the two the grid returns last. With both `resolved` it is sent `remediated`. Its `external_id` is the digest of its own key in either case, and a one-finding exposure gives the record it gave before. | fedramp_20x_vdr 0.5.16 (fedramp-20x-vdr-tap#106, vuln-mosaic-tap#105 VM-10); George, Q205a, 2026-12-17. |
| req-regscale-payload-10 | A Source Exposure's Fields Come From Every Member | Implemented | For two members: `first_seen_at` is the earlier `first_detected_at`; severity is from the higher score of either's vulnerabilities; `cve_ids` is the union; `title`, `description` and `tap_finding_id` are the earlier-detected member's; `tap_finding_ids` lists both. A member with no `first_detected_at` does not make the exposure unsendable while another has one. | George, Q205a, 2026-12-17. |

### Delivery

----

RID: `req-regscale-delivery`

Status: `In Development`

Each run makes at most two requests: one ingest of every record, then, when `publish_report` is set and the ingest was complete, one `vdr/publish`. Publishing fails closed: Trust Center's report is government-facing, so it is published only from an ingest that left nothing out. It makes one ingest request rather than several because no measurement has shown one is too big (`req-regscale-batching`). Each request is recorded before it is sent, and sent only when core's permit proceeds.

#### Implementation

1. Confirm the account (`req-regscale-credential-2`).
2. Build the records (`req-regscale-payload`). With no finding selected at all, the run concludes `not_sent` and makes no request. With findings selected but every one of them unsendable, the run makes no request and concludes `failed` (`req-regscale-report`): `deliver` raises `AllFindingsUnsendable`, whose text names the count and the scheme ("12 findings under scheme stackarmor have no first_detected_at; nothing was sent"). A run that could send nothing because the grid lacks data says so loudly, not as a quiet `not_sent`.
3. `permit = ctx.record_send("ingest")`. If `permit.proceed` is false, which is a dry run, stop there. Otherwise `POST {base_url}/api/v1/fedramp/20x/systems/{system_id}/vdr/findings/ingest/` with body `{"findings": [...]}`.
4. Map the response with `ctx.record_outcome(permit, outcome, response_status=..., accepted=..., rejected=..., counts=...)`:

| response | outcome | recorded |
| --- | --- | --- |
| 202, `rejected` empty | `delivered` | `accepted`; `counts` `{created, gap_fill_only, unsendable}` (`gap_fill_only` as a count of its indexes) |
| 202, `rejected` not empty | `partial` | as above, plus `rejected` as a count; each rejected `index` and `error` goes in the failure text (see Failure text) |
| 400, 401, 403, 404 | `refused` | `response_status`; the error envelope's `code` and `message` in the failure text (see Failure text) |
| 5xx, timeout, connection reset after the request was sent | `unknown` | `response_status` when there is one |

5. **Complete ingest gate.** The ingest is complete when its outcome is `delivered`, `accepted` equals the number of records sent, and the counts `gap_fill_only` and `unsendable` are both 0. A response that accepts fewer records than were sent without listing them in `rejected` is incomplete too: a record that goes missing silently still blocks the publish. Only then, and only when `publish_report` is set: `permit = ctx.record_send("publish")`, then `POST {base_url}/api/v1/fedramp/20x/systems/{system_id}/vdr/publish/`. Record it the same way, with the returned artifact id as `remote_reference`. An incomplete ingest makes no publish request, and the failure text names what blocked it (rejected, unaccounted-for, gap-fill-only or unsendable records, with their counts). The report Trust Center already holds stays as it was.
6. `ctx.record_versions(payload_format="trust-center-vdr-ingest", destination_api="trust-center-api-v1")`.

**Failure text.** The failure text is the message of the run report's error diagnostic and of the destination scope (`req-regscale-report`). Only fields the Trust Center schema documents are copied from a response into it: a rejected record's `index` and `error` (`VDRIngestRejectedRecordResponse`), and the standard error envelope's `code`, `message` and `request_id` (`ErrorEnvelopeDetail`). Nothing else is copied: no raw body, no headers, no other fields. Before it's recorded, every occurrence of the envelope's `api_key` in that text is replaced with `[redacted]`, so a destination that echoes the key can't put it on the grid. The text isn't truncated: a diagnostic's message has no bound. The report's summary has core's 2048-character bound, so it names only the diagnostic's code, never the text.

There is one attempt per operation, with no retries in v0 (`req-tap-cares-v0-emitter-18`). Core can't cut a socket that's already open (`req-tap-cares-v0-emitter-15`), so the emitter bounds its own I/O by the run's deadline. Each request's connect and read timeout is the time left until `ctx.deadline_at`, measured when the request starts. That adds no new number: `DEADLINE` stays the only bound, and a stalled Trust Center can't hold a worker past it. A request whose timeout fires records `unknown`. A non-empty `gap_fill_only` means the key isn't bound to the configured source, so those records only filled blank fields. The run records the count. The ingest outcome stays `delivered`, because Trust Center accepted the records, but the ingest isn't complete, so step 5 doesn't publish.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-delivery-1 | Recorded Before Sent | Implemented | For every request the fake receives, an attempt record exists that was committed before the request. | |
| req-regscale-delivery-2 | Dry Run Writes Nothing | Implemented | In a dry run, `emit` makes no request, and `confirm_account` isn't called. The only request the fake receives is the self-test's one profile read. | regscale-tap#4, relaxed for the self-test by Q128a |
| req-regscale-credential-5 | Self-Test Is One Read | Implemented | `self_test` makes exactly one `GET /api/auth/profile/`. A good key is `ready`; a refused key is `misconfigured` with the key not in the message; no listener is `error`. | Q128a |
| req-regscale-delivery-3 | Counts Recorded | Proposed | A 202 with 3 accepted, 2 created and none rejected records `delivered`, accepted 3, and counts `created` 2, `gap_fill_only` 0, `unsendable` 0. | |
| req-regscale-delivery-4 | Partial On Rejection | Implemented | A 202 with one rejected record records `partial`, and the failure text names its index and error. | |
| req-regscale-delivery-5 | Refused On Auth | Implemented | A wrong key records `refused` with status 401, and no publish is attempted. | |
| req-regscale-delivery-6 | Publish Only After A Complete Ingest | Implemented | With `publish_report` set, a complete ingest is followed by exactly one `publish` attempt. With it unset, or after a `partial`, `refused` or `unknown` ingest, or one with `accepted` below the records sent, or with `gap_fill_only` or `unsendable` above 0, there is none, and the failure text names the blocking counts. | Fails closed on known omissions. |
| req-regscale-delivery-8 | I/O Bounded By The Deadline | Implemented | Against a fake that accepts the connection and never answers, the request ends by `deadline_at` and records `unknown`, and the worker is free. | Core can't cut an open socket. |
| req-regscale-delivery-9 | All Unsendable Is Loud | Implemented | With three selected findings and none having `first_detected_at`, the fake receives no request, and the run concludes `failed` with failure text naming 3 and the scheme. With no finding selected, the outcome is `not_sent` and the run raises nothing; its conclusion is `req-regscale-report-4`. | Before the run report the no-finding case was not failed; Q112b (2026-12-01) makes `not_sent` outside a dry run a failed destination. |
| req-regscale-delivery-7 | No Retry | Proposed | A 503 on ingest records `unknown`, and the fake receives one ingest request in that run. | |

### The Run Report

----

RID: `req-regscale-report`

Status: `Implemented`

The emitter reports through core's run report (`req-tap-cares-run-report`, `req-tap-cares-run-conclusion` in `spec-tap-cares-run.md`). It sends to one place, so it declares one scope, `Scope("destination", "<host>:system/<system_id>")`, with the host taken from `base_url`. The tenant is left out: core masks every envelope string it finds in the report (`req-tap-cares-run-report-6`), and `tenant_schema` is one, so a key carrying it would be stored masked. The host is not an envelope string on its own (the envelope holds the whole URL), so it survives. The account identity keeps the tenant. The scope is declared before the grid is read, so a run that faults still shows where it was sending.

A delivery that stops short is not a fault in the emitter. `deliver` raises `DeliveryFailed` with a `code`, and `emit` catches it, records it as an error diagnostic with that `message_code` and the failure text, and returns normally. The run then closes `status = complete` with the delivery result in its conclusion (`req-tap-cares-run-conclusion-8`). Only a fault (the grid unreadable, a bug) or core's own refusal (`confirm_account`'s `misconfigured`) raises and closes the run `failed`.

#### Implementation

`emitters/trust_center_vdr.py`, `emit`:

1. Build the client, declare the destination scope.
2. Read the grid and build the records; set the counts `selected`, `sendable` and `unsendable` (`ctx.report.count`).
3. Call `deliver`; catch `DeliveryFailed`.
4. Read `ctx.delivery_outcome()` and map it with core's `outcome_scope` to the scope status: `delivered`, or `not_sent` in a dry run, is `complete`; `partial` is `partial`; `refused`, `unknown`, and `not_sent` outside a dry run are `failed` with the outcome as the reason. The scope's message is the failure text, when there is one.
5. When delivery stopped short but the scope is still `complete` (every record sent was accepted but the report was withheld for unsendable findings, or a dry run found every finding unsendable), `ctx.report.conclude` states a worse conclusion than the scope: `partial` after a delivered ingest, otherwise `failed`, with the diagnostic code in lower case as the reason.
6. With nothing selected outside a dry run, a `NOTHING_SELECTED` warning says the grid holds no exposure with a finding (Q200b: selection no longer depends on the scheme).
7. `set_summary`: how many findings were sent to which system and the outcome, or in a dry run how many would have been, plus the diagnostic code when delivery stopped short.

| `message_code` | Raised when |
| --- | --- |
| `ACCOUNT_CHECK_FAILED` | The profile read before the first send did not answer 200 with a usable id. |
| `ALL_FINDINGS_UNSENDABLE` | Findings were selected and none has a first-seen time. |
| `INGEST_NO_ANSWER` / `INGEST_REFUSED` | The ingest answered 5xx or not at all / anything but 202. |
| `PUBLISH_WITHHELD` | The ingest was incomplete, so the report was not published. |
| `PUBLISH_NO_ANSWER` / `PUBLISH_REFUSED` / `PUBLISH_UNDOCUMENTED` | The publish answered 5xx or not at all / 3xx or 4xx / a 2xx other than 201. |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-report-1 | One Destination | Implemented | A complete send, sealed by core's `seal`, gives one `destination` scope keyed `<host>:system/<id>`, unmasked when the envelope sets `tenant_schema`, `complete`, conclusion `complete`, and the counts `selected`, `sendable`, `unsendable`. A dry run is `complete` and sends nothing. A fault raises with the scope already declared. | |
| req-regscale-report-2 | Stopping Short Is A Normal Return | Implemented | A rejected record gives a `partial` scope and conclusion; a refused key gives `failed` / `not_sent`; a refused ingest gives `failed` / `refused`. Each run returns normally (`status = complete`), carries its error diagnostic, and core accepts the report, with no `api_key` in it. | |
| req-regscale-report-3 | Conclusion Worse Than The Scope | Implemented | One unsendable finding beside a delivered one gives a `complete` scope and conclusion `partial` / `publish_withheld`; every finding unsendable concludes `failed`, in a dry run as well. | |
| req-regscale-report-4 | Nothing Selected | Implemented | With no exposure selected (the grid holds no exposure with a finding) outside a dry run, the scope is `failed` / `not_sent`, the conclusion `failed`, with a `NOTHING_SELECTED` warning saying so and no error. | Q112b. The warning's wording follows Q200b: it no longer says no finding has an evaluation under the scheme. |

### Closing Remediated Findings

----

RID: `req-regscale-remediation`

Status: `In Development`

Trust Center's schema documents no way for ingest to close a finding. Ingest is idempotent on `(source, external_id)`, and its records are free-form objects. The status endpoint says: "Scanners own detection via re-ingest; this PATCH is for the human-driven statuses — triage (evaluating / remediating), risk acceptance, false positive, or a manual remediated" (*documented*). So v0 closes by re-ingest: an exposure that closed (the container stopped running it) or whose findings all resolved is sent with `status` `remediated`. `remediated_at` is sent only when TAP knows when the finding was resolved, which it doesn't in v0, because `compliance_finding` carries no resolution time. So it's omitted, and Trust Center stamps its own.

**A withdrawn finding is sent `remediated` too** (George, Q56 option i, 2026-12-12). compliance_core marks a finding `withdrawn` when it left the open set without a fix: its host retired, out of scope, ignored at the source. Trust Center's statuses have no closed-but-not-remediated value, and George's Q55a is that such a finding should close and drop off the open list. So it is sent `remediated`, and `raw_payload.withdrawal` says why: `withdrawn_at`, the finding's `withdrawn_at` as its producer stated it (compliance_core 0.9.7), and `reason`, its `withdrawal_reason` (an open vocabulary, sent as stored). A withdrawal whose time nobody observed is sent with `withdrawn_at` null; no other time stands in for it. `remediated_at` is not sent for it, because the finding was not remediated. Inside TAP the finding keeps its own `withdrawn` disposition (fedramp_20x_vdr `req-fedramp-20x-vdr-mapping-16`); this is only how Trust Center is told.

**A closed exposure that nothing fixed is sent `remediated` with the reason** (George, Q458 a, 2026-12-30). fedramp_20x_vdr closes an exposure in three cases where no fix happened: another exposure replaced it (`req-fedramp-20x-vdr-supersession`), its finding was deleted, or its finding stayed open and lost its vulnerability (`req-fedramp-20x-vdr-supersession-9`). Its own report leaves these out of the remediated list. Trust Center has no closed-but-not-remediated status, so the record is sent `remediated`, as for a withdrawal, and `raw_payload.closure` says why: `reason` is `superseded`, `finding_deleted` or `finding_unlinked`, and `successors` lists the `external_id` of each exposure that replaced a superseded one, sorted, and is empty for the other two reasons. A successor the run did not read as an exposure is left out. The emitter does not derive the reading. It calls fedramp_20x_vdr's shared rule (`supersession.superseded_exposures` and `supersession.finding_gone_exposures`, 0.9) and sends that rule's own reason values; superseded is read first, as in the report. Both calls read history, which the emitter's actor may (`grid.read_history` is in the `tap_cares.emitter` role); they run only when the grid holds a closed exposure. An exposure whose finding lost its vulnerability has no CVSS score left, so its record's severity is the configured `unscored_severity`. A closed exposure that carries no `closure` closed because it was fixed or its container stopped.

**A deleted finding's record is rebuilt from history** (George, Q479 b, 2026-12-31). An exposure whose finding was deleted has no finding left to read, and without a record Trust Center would keep the last one it was sent, which said `open`. So the record is rebuilt from the finding's last history version, the one it was deleted at: title, `first_seen_at`, description and `detection_source` come from it, `external_id` from the exposure's own key as always, and it is sent `remediated` with `closure.reason` `finding_deleted`. Its vulnerability links are gone with it, so severity is the configured `unscored_severity` and no `cve_ids` are sent. The edge to a deleted finding is gone and no instant is known at which it stood, so the finding is found by the identity the exposure keeps in its key (`finding_source`, `finding_source_key`): the finding existed when the exposure was created, so it is among the findings as they stood at that instant (`tap_grid.history.nodes_as_of`), listed as deleted since. One listing answers every such exposure whose finding still stood at its instant, so the listings are taken from the newest instant down until no exposure is left; one many-subject read (`tap_grid.history.timelines`) then gives each finding's last version. This costs, per run, at least one listing of every finding as of an instant when any deleted-finding exposure exists, and one more for each exposure whose finding was deleted before the instant already listed. An exposure whose finding history holds no version, or that names no finding identity, cannot be rebuilt: nothing is sent for it, and the run report counts it as `deleted_unrebuilt` and names it (exposure id and `external_id`) in the warning `FINDING_DELETED_NO_HISTORY`. The destination still shows such a finding open, so it holds the run's conclusion below complete exactly as an unsendable finding does: the report is not published and the run concludes `partial`, or `failed` when nothing else was sent. A source exposure is rebuilt from the one finding its key names.

If the field box shows that ingest doesn't honour `status`, closing moves to the status PATCH by a spec amendment, because the PATCH is a different, human-workflow endpoint with its own role needs. v0 doesn't build that fallback in advance.

#### Implementation

The `status` mapping is in `req-regscale-payload`. The field-box check is a manual procedure in `docs/field-box.md`:

1. ingest one open finding;
2. ingest it again resolved;
3. read it back with `GET .../vdr/findings/?external_id=` and record the observed `status` and `remediated_at`, with the date.

The fake stores `status` and `remediated_at` from an ingest record but applies neither, because the schema doesn't say ingest applies them. The end-to-end test asserts the record the emitter *sent*, not a closure the fake can't vouch for.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-remediation-1 | Resolved Sent Remediated | Implemented | A finding whose status moves from `open` to `resolved` between two runs, or an exposure that closes, is sent `remediated` in the second run, under the same `external_id`. | |
| req-regscale-remediation-3 | Withdrawn Sent Remediated | Implemented | A finding sent `open` and then `withdrawn` is sent `remediated` under the same `external_id`, with `raw_payload.withdrawal` holding its `withdrawn_at` and `withdrawal_reason`; a withdrawn finding with no `withdrawn_at` is sent with the reason and a null time. A further run sends the same record, and the fake's `updated_at` does not move. An open or resolved finding carries no `withdrawal`. | George, Q56 option i (2026-12-12). Whether ingest honours `remediated` at all is still `-2`. |
| req-regscale-remediation-4 | A Source Exposure Is Withdrawn Only When Every Member Is | Implemented | A source exposure with two withdrawn members carries `withdrawal` with the later `withdrawn_at` and that member's reason; with one member's time unknown, a null time and the shared reason, or a null reason when they differ. With one member withdrawn and one open it is sent `open` with no `withdrawal`; with one withdrawn and one resolved, `remediated` with no `withdrawal`. | George, Q205a, 2026-12-17: the conservative value of each field. |
| req-regscale-remediation-5 | A Closed Exposure Nothing Fixed Says Why | Implemented | On a real grid, read as a user holding the emitter's role: an exposure closed and marked superseded is sent `remediated` with `raw_payload.closure` `{"reason": "superseded", "successors": [the successor's external_id]}`, and the successor is sent `open` with no `closure`. An exposure closed while its finding is open and concerns no vulnerability is sent `remediated` with reason `finding_unlinked`, no successors and severity basis `unscored`. An exposure closed after its finding resolved carries no `closure`. | The reasons are fedramp_20x_vdr's constants, imported. |
| req-regscale-remediation-6 | A Deleted Finding's Record Is Rebuilt From History | Implemented | On a real grid, read as a user holding the emitter's role: a finding renamed, then deleted, with its exposure then closed, yields one record sent `remediated` with `closure.reason` `finding_deleted`, the title of its last version, its `first_seen_at`, its `detection_source` and its entity id as `tap_finding_id`; another exposure's record is unchanged. With that finding's history rows removed, no record is sent for the exposure and the read names it; the emitter's report then carries the count `deleted_unrebuilt` and the warning `FINDING_DELETED_NO_HISTORY` naming its `external_id`, the report is not published and the run concludes `partial`; with nothing else to send it concludes `failed`. | George, Q479 b. |
| req-regscale-remediation-2 | Observed On The Field Box | Proposed | `docs/field-box.md` records the date and the observed `status` after a remediated re-ingest. If ingest didn't close the finding, an issue proposes the PATCH amendment. | The one claim v0 can't prove in CI. |

### The Fake Trust Center

----

RID: `req-regscale-fake`

Status: `In Development`

A test double built only from the Trust Center schema, so the plugin's tests exercise real HTTP without a network. Anything the schema doesn't document isn't built, and is listed instead.

#### Implementation

- `tap_plugin/regscale/fake_trust_center.py`: pure stdlib (`wsgiref`, `json`, `threading`), listening on 127.0.0.1 only, with each behaviour citing the schema component it comes from. It covers:
  - ingest, which is idempotent on `(source, external_id)` per system and returns `VDRFindingsIngestResponse`;
  - the findings list with its `?id=` and `external_id` filters;
  - `X-API-Key` with scope and `allowed_source`;
  - gap-fill for an unbound key pushing a privileged source;
  - an optional `X-Tenant-Schema`;
  - 404 for an unknown system;
  - `GET /api/auth/profile/` and `POST .../vdr/publish/`.

  Its module docstring keeps the "UNDOCUMENTED, verify on the field box" list.
- `tap_plugin/regscale/management/commands/regscale_mock_trust_center.py`: the fake as a mock-up a configuration can send to, for a rehearsal before the real site (`-fake-6`). It binds 127.0.0.1 only, wraps the socket in TLS from `--cert` and `--key`, reads one API key from `--api-key-file` (never from argv), and optionally rewrites `--state-file` after every request. It adds no dependency: the certificate comes from the operator (`docs/mock-trust-center.md` gives the `openssl` line).
- `tap_plugin/regscale/tests/test_end_to_end.py`: on the plugin's `ci` stack, an operator actor holding `cares.configure`, `cares.arm_emitters` and `cares.schedule_emitters` creates the configuration, arms it, and runs the emitter three times against the fake: first send, unchanged re-send, then a finding resolved in between.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-regscale-fake-1 | Schema-Cited | Proposed | Every behaviour of the fake carries a comment naming its schema path or component. Undocumented choices are marked `UNDOCUMENTED:` and listed in the docstring. | |
| req-regscale-fake-2 | Create | Implemented | The first run's ingest creates every sent finding: `created` equals the number of records. | |
| req-regscale-fake-3 | Unchanged Re-send | Implemented | A second run with no grid change gives `accepted` equal to the records and `created` 0. | |
| req-regscale-fake-4 | Close Remediated | Implemented | After a finding is resolved on the grid, the third run sends it `remediated`, and `created` is 0. | Closing in a real Trust Center is `-remediation-2`. |
| req-regscale-fake-6 | Runnable as a Mock-up | Implemented | `manage.py regscale_mock_trust_center` serves the fake on 127.0.0.1 only, over TLS from the operator's certificate and key, with one API key read from a file and bound to `--source` (or `--unbound`), so an envelope's `base_url` can point a configuration at it for a rehearsal send. `docs/mock-trust-center.md` is the setup. | Ruled Q135a, 2026-11-28: rehearse against the fake before the real site. |
| req-regscale-fake-5 | Operator-Made | Proposed | The configuration in the end-to-end test is written by an operator actor, never by a seed or the bootloader. A run before arming sends nothing. | |

### RegScale Core Adapter

----

RID: `req-regscale-core-adapter`

Status: `Backlog`

The same findings sent to RegScale Core's own API, behind the same plugin, as a second emitter. Ruled Trust Center first (2026-11-24). Taken up when a deployment reports to Core rather than to a Trust Center.

### POA&M Ingest

----

RID: `req-regscale-poam`

Status: `Backlog`

Trust Center also issues `ingest.poam.write` keys. Plans of action and milestones are a separate document with their own TAP source, and they wait for that source.

### Request Batching

----

RID: `req-regscale-batching`

Status: `Backlog`

Splitting the ingest into several requests. Trust Center documents no batch limit. A batch size is a limit, so it's proposed only with a measurement that shows one request failing or timing out, and only with George's approval (`no-arbitrary-limits-without-asking`).

## Model catalog

This plugin ships no TAP-managed types. It reads `compliance_core__compliance_finding`, `compliance_core__compliance_vulnerability` and `fedramp_20x_vdr__vdr_evaluation`, and core's emission job records each run.

## Edge types

None. It reads `CONCERNS_COMPLIANCE_VULNERABILITY` (compliance_core) and writes no edge (see `req-regscale-payload`, What is not linked).
