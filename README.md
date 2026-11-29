# regscale-tap

**TAP RegScale plugin — emits a TAP instance's FedRAMP 20x VDR findings to a RegScale Trust Center.**

> Status: pre-alpha (2026-11-28). Nothing emits yet; the spec is the plan.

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
