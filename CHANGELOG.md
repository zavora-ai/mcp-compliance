# Changelog

## [1.1.0] - 2026-08-13

### Changed
- Upgraded to rmcp 3.1.2 and raised the minimum supported Rust version to 1.94.1.
- Added MCP 2026-07-28 stateless request handling while retaining MCP 2025-11-25 initialization compatibility.

### Added
- Per-request identity and protocol metadata, on-demand discovery/cache hints, and the configured Tasks and sealed MRTR approval policies.

## [1.0.0] - 2026-05-27

### Added
- `framework_create` / `framework_list` — regulatory framework registry
- `policy_create` / `policy_list` — compliance policies with review cycles
- `control_create` / `control_list` / `control_test` — controls (preventive, detective, corrective)
- `audit_create` / `audit_list` — audit lifecycle management
- `finding_create` / `finding_update` / `finding_list` — audit findings with severity
- `evidence_collect` / `evidence_list` — evidence collection for controls
- `risk_create` / `risk_list` — risk assessment with likelihood x impact matrix
- `gap_analysis` — framework gap analysis (missing controls, evidence, untested)
- `training_create` / `training_complete` / `training_list` — compliance training tracking
- `dsar_create` / `dsar_update` / `dsar_list` — GDPR Data Subject Access Requests (30-day SLA)
- `incident_create` / `incident_update` / `incident_list` — incident management
- `dashboard` — compliance summary dashboard
