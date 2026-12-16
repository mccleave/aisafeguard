# AI SAFEGUARD Development Roadmap

## v1.2 — Dashboard and reporting

**Status: Implemented.**

- Dashboard metrics, risk summary, and up to 25 retained events.
- JSON and CSV event report exports.
- Responsive static-site delivery.

## v1.3 — Explainable assessments

**Status: Implemented as the rule-based baseline.**

- Rule-match heuristic confidence with a non-probability disclaimer.
- Existing classifications and legacy scores retained for stored events.
- Illustrative ATT&CK context and static recommended actions.

## v1.4 — Trend analysis and resilience monitoring

**Status: Implemented.**

- Rolling event metrics, score snapshots, risk comparisons, posture bands, critical-event list, category frequency, risk distribution, and trend exports.
- Trend definitions and retained-history bounds documented in the README.

## v1.5 — On-device AI classification

**Status: Initial prototype implemented; model quality and browser compatibility require evaluation.**

- Run zero-shot text classification in the browser with Transformers.js and `Xenova/mobilebert-uncased-mnli`.
- Select a risk label and a broad event category from explicit candidate labels.
- Display separate relative model scores for risk and category; do not describe them as probabilities.
- Fall back to the original keyword rules on model load, inference, or output-validation failures, with visible engine status.
- Keep inference in-browser; load a versioned runtime and identified model source.
- Preserve historical legacy records without silently reclassifying their risk, category, or heuristic score.
- Record which engine produced each assessment in history and exports.

### Optional local monitor

The repository also includes a read-only Linux SSH authentication monitor (`linux_monitor.py`). It alerts on repeated failed password attempts by source address; it does not identify a person, block traffic, or claim comprehensive threat detection.

## Central platform foundation

**Status: Early implementation; not production-ready or deployed.**

- Loopback-only Python API with strict structured-event validation, pagination, request-size limits, rate limiting, idempotent event IDs, and database retention.
- Multi-tenant organizations and memberships; tenant-scoped operator event, analytics, and country aggregate reads.
- Per-organization sensor credentials, stored as hashes, with operator CLI enrollment, revocation, and token rotation. Ingestion tenant is derived from the sensor token.
- OIDC-proxy identity boundary plus membership authorization on every operator read.
- Optional local CIDR-to-country enrichment; map API returns country totals without source IPs.
- Public local-history charts and an operator map page that requires same-origin protected platform hosting.
- Linux SSH monitor can send threshold alerts to the API over HTTPS.

### Production readiness work

- Implement and review the real OIDC reverse proxy and TLS deployment for the selected customer and identity provider.
- Replace single-instance SQLite storage with managed, backed-up database storage and migrations.
- Serve the operator map and future platform dashboards from the protected API origin; keep the GitHub Pages demo disconnected.
- Select a lawful GeoIP data source, provide a maintained local country-range export, and define its refresh process.
- Add operational alert delivery, monitoring, restore tests, host hardening, and independent security review.
- Define privacy, retention, membership lifecycle, access review, and incident-response ownership.

## Next platform milestone — Authenticated staging pilot

**Status: Draft; deployment target, OIDC provider, and GeoIP data source must be selected before implementation.**

### Goal

Deploy the multi-tenant API to a non-production, single-host environment and verify the trust boundary from two isolated Linux SSH sensors through tenant-scoped operator review. Add the country map only after a locally maintained GeoIP range export is configured. This milestone validates the OIDC/TLS deployment path; it does not claim production readiness.

### Scope

- Select the pilot host/environment, DNS name, OIDC issuer/client registration, tenant administrators, GeoIP data source, and secret-management method.
- Deploy the API bound to loopback behind a maintained reverse proxy with TLS and OIDC-protected operator reads.
- Configure the proxy to remove inbound identity headers, set verified identity only after authentication, and keep the API port unreachable externally.
- Create two pilot organizations with separate memberships; prove members cannot read another tenant's events or aggregates.
- Enroll one test Linux sensor per organization using distinct tokens; verify tenant-bound structured ingestion, event review, token revocation, and token rotation.
- Configure and validate a locally stored CIDR-to-country data export; verify the map receives only country-level aggregates and no addresses go to third parties.
- Document retention behavior, database backup/restore procedure, operational logs, health checks, and recovery steps.
- Keep the browser demonstrator separate; do not expose event data through the public GitHub Pages site in this milestone.

### Acceptance criteria

- Unauthenticated users and authenticated users without organization membership cannot read tenant data.
- Spoofed identity headers from clients do not grant access.
- The API listener is not reachable from outside the host; public access is TLS-only through the reverse proxy.
- A sensor token can submit only to its bound tenant; revoked tokens are denied.
- Tests cover authentication boundaries, cross-tenant isolation, event validation, token lifecycle, and country aggregation without source addresses.
- Deployment configuration contains no committed credentials, and logs do not include tokens or raw authentication log lines.
- The pilot documentation states its limitations and has an operator/rollback procedure.

### Out of scope

- Production rollout, multi-region availability, managed database migration, automated blocking, or broad endpoint monitoring.
- Connecting the public demo or unreviewed AI classifications to operational alerting.
- Treating event sources as identified people or attributing malicious intent.

### Remaining work

- Evaluate the candidate label wording and model outputs against a reviewed set of representative, non-sensitive test events, including ambiguous and benign cases.
- Measure model download size, cold-start time, and inference latency on target mobile and desktop browsers.
- Review runtime/model provenance, licensing, integrity pinning, and update process before public production use.
- Consider keeping a rule-based demo mode only if it is explicitly labelled and users can distinguish its scores from model outputs.

### Limitations and data boundary

The selected model is general-purpose natural-language inference, not a cybersecurity-trained or validated detector. Model scores are label-relative outputs, not calibrated incident probabilities. Event text is processed in the browser and is not intentionally sent to model hosts; the page downloads JavaScript/model files from third parties. Browser local storage is not encrypted. Do not enter secrets or sensitive personal information.

## v1.6 — Incident playbooks

**Status: Proposed.**

- Add reviewed, structured response and recovery playbooks for supported event categories.
- Separate containment, investigation, recovery, and follow-up guidance.
- Keep all recommendations advisory; do not imply automated response.

## v2.0 — Validated AI-assisted analysis

**Status: Vision only.**

Any more capable AI analysis requires a defined privacy design, documented model/data provenance, representative evaluation, calibrated and carefully explained outputs, failure handling, and human review. No event text should be sent to a remote AI service without explicit consent and a documented data-handling design.
