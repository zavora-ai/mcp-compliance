# Compliance MCP Server

[![Crates.io](https://img.shields.io/crates/v/mcp-compliance.svg)](https://crates.io/crates/mcp-compliance)
[![Docs.rs](https://docs.rs/mcp-compliance/badge.svg)](https://docs.rs/mcp-compliance)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![ADK-Rust Enterprise](https://img.shields.io/badge/ADK--Rust-Enterprise-purple.svg)](https://enterprise.adk-rust.com)
[![Registry Ready](https://img.shields.io/badge/ADK_Registry-Ready-green.svg)](https://enterprise.adk-rust.com)

Regulatory compliance engine for [ADK-Rust Enterprise](https://enterprise.adk-rust.com) agents. Provides 27 MCP tools covering the full compliance lifecycle — frameworks, policies, controls, audits, findings, evidence collection, risk assessments, gap analysis, training tracking, GDPR DSARs, and incident management. Supports GDPR, SOX, HIPAA, ISO 27001, PCI-DSS, SOC2, and NIST out of the box.

## Key Principles

- **Framework-driven** — map policies and controls to any regulatory framework
- **Audit lifecycle** — plan, execute, find, remediate, close
- **Evidence-based** — collect and link evidence to controls for audit readiness
- **Risk matrix** — likelihood x impact scoring with auto-classification
- **Gap analysis** — identify missing controls, untested controls, missing evidence
- **GDPR built-in** — DSAR management with 30-day SLA tracking
- **Incident response** — report, investigate, contain, resolve
- **Zero configuration** — starts immediately with no external dependencies

## Tools (27)

### Frameworks (2)

| Tool | Description |
|------|-------------|
| `framework_create` | Register framework (GDPR, SOX, HIPAA, ISO27001, PCI-DSS, SOC2, NIST, custom) |
| `framework_list` | List all registered frameworks |

### Policies (2)

| Tool | Description |
|------|-------------|
| `policy_create` | Create policy (data protection, access control, incident response, etc) |
| `policy_list` | List policies with review status |

### Controls (3)

| Tool | Description |
|------|-------------|
| `control_create` | Create control (preventive, detective, corrective) linked to policy |
| `control_list` | List controls with testing status |
| `control_test` | Mark control as tested |

### Audits (2)

| Tool | Description |
|------|-------------|
| `audit_create` | Create audit (internal, external, certification) |
| `audit_list` | List audits with findings count |

### Findings (3)

| Tool | Description |
|------|-------------|
| `finding_create` | Record finding (critical, high, medium, low) |
| `finding_update` | Update status (open, in_progress, remediated, accepted, closed) |
| `finding_list` | List findings with open count |

### Evidence (2)

| Tool | Description |
|------|-------------|
| `evidence_collect` | Collect evidence (screenshot, log, report, attestation, config) |
| `evidence_list` | List evidence for a control |

### Risk Assessment (2)

| Tool | Description |
|------|-------------|
| `risk_create` | Create risk (likelihood 1-5 x impact 1-5 = auto score and level) |
| `risk_list` | List risks sorted by score, with critical/high counts |

### Gap Analysis (1)

| Tool | Description |
|------|-------------|
| `gap_analysis` | Framework gap analysis: missing controls, missing evidence, untested controls |

### Training (3)

| Tool | Description |
|------|-------------|
| `training_create` | Create training requirement, assign to users |
| `training_complete` | Mark training completed by user |
| `training_list` | List trainings with completion rates |

### GDPR - DSARs (3)

| Tool | Description |
|------|-------------|
| `dsar_create` | Create DSAR (access, erasure, portability, rectification, restriction) |
| `dsar_update` | Update DSAR status |
| `dsar_list` | List DSARs with overdue count (30-day SLA) |

### Incidents (3)

| Tool | Description |
|------|-------------|
| `incident_create` | Report incident (data breach, unauthorized access, policy violation) |
| `incident_update` | Update status (reported, investigating, contained, resolved, closed) |
| `incident_list` | List incidents with open count |

### Dashboard (1)

| Tool | Description |
|------|-------------|
| `dashboard` | Compliance summary: frameworks, policies, findings, risks, DSARs, incidents |

## Installation

```bash
cargo install mcp-compliance
```

### Client Configuration

```json
{
  "mcpServers": {
    "compliance": { "command": "mcp-compliance" }
  }
}
```

## Quick Start

### 1. Set up framework and policies

```json
{"name": "framework_create", "arguments": {"name": "GDPR", "version": "2018", "description": "EU General Data Protection Regulation"}}
{"name": "policy_create", "arguments": {"title": "Data Protection Policy", "framework_id": "fw_abc", "category": "data_protection", "description": "Controls for personal data handling", "owner": "DPO"}}
```

### 2. Define controls and collect evidence

```json
{"name": "control_create", "arguments": {"title": "Encryption at Rest", "policy_id": "pol_abc", "control_type": "preventive", "frequency": "continuous", "description": "All PII encrypted with AES-256", "owner": "security_team"}}
{"name": "evidence_collect", "arguments": {"control_id": "ctrl_abc", "title": "AWS KMS Config Export", "evidence_type": "config", "url": "s3://evidence/kms-config.json", "collected_by": "james"}}
```

### 3. Run audit and record findings

```json
{"name": "audit_create", "arguments": {"title": "Q2 GDPR Audit", "framework_id": "fw_abc", "scope": "All EU data processing", "auditor": "External Auditor Ltd", "due_date": "2026-06-30"}}
{"name": "finding_create", "arguments": {"audit_id": "aud_abc", "title": "Missing consent records", "severity": "high", "description": "No consent audit trail for marketing emails"}}
```

### 4. Risk assessment

```json
{"name": "risk_create", "arguments": {"title": "Third-party data breach", "category": "vendor", "likelihood": 3, "impact": 5, "description": "Vendor with access to PII has weak security", "owner": "CISO", "mitigation": "Require SOC2 from all vendors"}}
```

### 5. GDPR DSAR

```json
{"name": "dsar_create", "arguments": {"request_type": "erasure", "subject_name": "John Doe", "subject_email": "john@example.com", "details": "Delete all my data"}}
```

## Competitive Comparison

| Feature | OneTrust | Vanta | Drata | ServiceNow GRC | **Us** |
|---------|:-:|:-:|:-:|:-:|:-:|
| Framework management | ✅ | ✅ | ✅ | ✅ | ✅ |
| Policy management | ✅ | ✅ | ✅ | ✅ | ✅ |
| Controls | ✅ | ✅ | ✅ | ✅ | ✅ |
| Audit management | ✅ | ❌ | ❌ | ✅ | ✅ |
| Findings tracking | ✅ | ✅ | ✅ | ✅ | ✅ |
| Evidence collection | ✅ | ✅ | ✅ | ✅ | ✅ |
| Risk assessment | ✅ | ❌ | ❌ | ✅ | ✅ |
| Gap analysis | ✅ | ✅ | ✅ | ✅ | ✅ |
| Training tracking | ✅ | ✅ | ✅ | ❌ | ✅ |
| GDPR DSARs | ✅ | ❌ | ❌ | ✅ | ✅ |
| Incident management | ✅ | ❌ | ❌ | ✅ | ✅ |
| Zero config | ❌ | ❌ | ❌ | ❌ | ✅ |
| Open source | ❌ | ❌ | ❌ | ❌ | ✅ |
| MCP native | ❌ | ❌ | ❌ | ❌ | ✅ |

## Error Codes

| Code | Meaning |
|------|---------|
| `CONTROL_NOT_FOUND` | Control ID does not exist |
| `FINDING_NOT_FOUND` | Finding ID does not exist |
| `TRAINING_NOT_FOUND` | Training ID does not exist |
| `DSAR_NOT_FOUND` | DSAR ID does not exist |
| `INCIDENT_NOT_FOUND` | Incident ID does not exist |

## License

Apache-2.0

---

Part of the [ADK-Rust Enterprise](https://enterprise.adk-rust.com) MCP server ecosystem.

Built with ❤️ by [Zavora AI](https://zavora.ai)

## rmcp and MCP compatibility

This server is built with [`rmcp` 3.1.2](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.1.2) and requires Rust 1.94.1 or newer. The rmcp 3 rollout retains legacy MCP initialization compatibility and targets MCP protocol revisions `2025-11-25` and `2026-07-28`.

## MCP 2026-07-28 rollout (P3 regulated)

This server uses `rmcp` 3.1.2 and `adk-mcp-sdk` 0.2 with a minimum supported
Rust version of **1.94.1**. It accepts stateless MCP 2026 requests with
per-request protocol, client identity, and capability metadata while retaining
the legacy MCP 2025-11-25 initialize flow for ordinary tools.

- **Tasks:** `evidence_collect`
- **MRTR approvals:** `framework_create`, `policy_create`, `control_create`, `audit_create`, `finding_create`, `finding_update`, `risk_create`, `training_create`, `dsar_create`, `dsar_update`, `incident_create`, `incident_update`
- **Discovery and routing:** rmcp serves on-demand discovery and validates the
  per-request protocol envelope; HTTP deployments can route with `Mcp-Method`
  and `Mcp-Name`. The packaged binary currently uses stdio.
- **Caching:** `tools/list` returns a public `ttlMs` of 60,000 for MCP 2026;
  rmcp omits the cache fields for legacy clients.
- **Deprecated extensions:** this server does not add new Roots, Sampling, or
  dynamic client-registration dependencies.

Protected tools require `MCP_REQUEST_STATE_KEY` with at least 32 high-entropy
bytes. All replicas must share that key so sealed approval state can resume on
another instance. Approval state is bound to the client identity, tool, and
arguments and expires after two minutes. Missing identity, invalid state,
rejection, or legacy protocol use fails closed. Task records are process-local
for the current stdio runtime; use a durable task store before deploying the
server behind scale-to-zero HTTP infrastructure.
