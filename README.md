# regscale-tap

**TAP RegScale plugin — emits a TAP instance's FedRAMP 20x VDR findings to a RegScale Trust Center.**

> Status: alpha. The emitter ships (v0.2.0) and has sent to a Trust Center test system with a tenant API key.

## The credential

A **tenant API key** (Admin Dashboard → API Keys) with purpose scope **`fedramp.vdr.write`**, bound with
`allowed_source` to the configuration's `source`. Not an ingest key: `ingest.vdr.write` keys are refused on the
findings path this plugin uses. A tenant key acts with its owner's role on other endpoints, so mint it under a
dedicated service user with the smallest role the tenant allows (CanManageContent when the configuration
publishes). Details: `specs/spec-regscale-v0.md`, `req-regscale-credential`.

## What this plugin owns

- An **emitter** (`regscale:trust_center_vdr`) built on TAP core's emitter primitive and run
  configurations: on a schedule, under an operator-made and armed run configuration, it sends one
  Trust Center ingest record per VDR finding to one Trust Center system, then asks Trust Center to
  publish its Vulnerability Detail Report.

## Rehearsing a send

`manage.py regscale_mock_trust_center` serves the plugin's schema-built fake Trust Center on loopback, so a
configuration can send to it before it sends to the real site. Setup: [docs/mock-trust-center.md](docs/mock-trust-center.md).

## What lives elsewhere

- The findings and their VDR evaluations: **compliance_core** and **fedramp_20x_vdr**.
- The FedRAMP CR26 VDR documents built by TAP: **fedramp_20x_vdr**'s export.
- Accept and false-positive decisions: RegScale's own workflow.
