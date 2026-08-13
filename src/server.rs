use rmcp::{handler::server::wrapper::Parameters, schemars, tool, tool_router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn short_id() -> String { uuid::Uuid::new_v4().to_string()[..8].to_string() }
fn now() -> String { chrono::Utc::now().to_rfc3339() }

// === Input Types ===

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FrameworkInput { pub name: String, pub version: Option<String>, pub description: Option<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct PolicyInput { pub title: String, pub framework_id: Option<String>, pub category: String, pub description: String, pub owner: String, pub review_cycle_days: Option<u32> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ControlInput { pub title: String, pub policy_id: String, pub control_type: String, pub frequency: String, pub description: String, pub owner: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AuditInput { pub title: String, pub framework_id: Option<String>, pub scope: String, pub auditor: String, pub due_date: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FindingInput { pub audit_id: String, pub control_id: Option<String>, pub title: String, pub severity: String, pub description: String, pub remediation: Option<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct EvidenceInput { pub control_id: String, pub title: String, pub evidence_type: String, pub url: Option<String>, pub notes: Option<String>, pub collected_by: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RiskInput { pub title: String, pub category: String, pub likelihood: u8, pub impact: u8, pub description: String, pub owner: String, pub mitigation: Option<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct IdInput { pub id: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FindingUpdateInput { pub finding_id: String, pub status: String, pub notes: Option<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GapInput { pub framework_id: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TrainingInput { pub title: String, pub framework_id: Option<String>, pub required_by: String, pub assignees: Vec<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TrainingCompleteInput { pub training_id: String, pub user: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DsarInput { pub request_type: String, pub subject_name: String, pub subject_email: String, pub details: Option<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DsarUpdateInput { pub dsar_id: String, pub status: String, pub notes: Option<String> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct IncidentInput { pub title: String, pub severity: String, pub description: String, pub affected_systems: Vec<String>, pub reported_by: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct IncidentUpdateInput { pub incident_id: String, pub status: String, pub notes: Option<String> }

// === Data Models ===

#[derive(Clone, serde::Serialize)]
struct Framework { id: String, name: String, version: String, description: String, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Policy { id: String, title: String, framework_id: Option<String>, category: String, description: String, owner: String, status: String, review_cycle_days: u32, last_reviewed: String, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Control { id: String, title: String, policy_id: String, control_type: String, frequency: String, description: String, owner: String, status: String, last_tested: Option<String>, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Audit { id: String, title: String, framework_id: Option<String>, scope: String, auditor: String, status: String, due_date: String, findings_count: usize, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Finding { id: String, audit_id: String, control_id: Option<String>, title: String, severity: String, description: String, remediation: Option<String>, status: String, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Evidence { id: String, control_id: String, title: String, evidence_type: String, url: Option<String>, notes: Option<String>, collected_by: String, collected_at: String }
#[derive(Clone, serde::Serialize)]
struct Risk { id: String, title: String, category: String, likelihood: u8, impact: u8, score: u8, level: String, description: String, owner: String, mitigation: Option<String>, status: String, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Training { id: String, title: String, framework_id: Option<String>, required_by: String, assignees: Vec<String>, completed: Vec<String>, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Dsar { id: String, request_type: String, subject_name: String, subject_email: String, details: Option<String>, status: String, due_date: String, created_at: String }
#[derive(Clone, serde::Serialize)]
struct Incident { id: String, title: String, severity: String, description: String, affected_systems: Vec<String>, reported_by: String, status: String, created_at: String }

// === Server ===

#[derive(Clone)]
pub struct ComplianceServer {
    frameworks: Arc<Mutex<HashMap<String, Framework>>>,
    policies: Arc<Mutex<HashMap<String, Policy>>>,
    controls: Arc<Mutex<HashMap<String, Control>>>,
    audits: Arc<Mutex<HashMap<String, Audit>>>,
    findings: Arc<Mutex<Vec<Finding>>>,
    evidence: Arc<Mutex<Vec<Evidence>>>,
    risks: Arc<Mutex<HashMap<String, Risk>>>,
    trainings: Arc<Mutex<HashMap<String, Training>>>,
    dsars: Arc<Mutex<HashMap<String, Dsar>>>,
    incidents: Arc<Mutex<HashMap<String, Incident>>>,
}

impl ComplianceServer {
    pub fn new() -> Self {
        Self { frameworks: Default::default(), policies: Default::default(), controls: Default::default(), audits: Default::default(), findings: Default::default(), evidence: Default::default(), risks: Default::default(), trainings: Default::default(), dsars: Default::default(), incidents: Default::default() }
    }
}

#[tool_router]
impl ComplianceServer {
    // === Frameworks ===

    #[tool(description = "Register a compliance framework (GDPR, SOX, HIPAA, ISO27001, PCI-DSS, SOC2, NIST, custom).")]
    async fn framework_create(&self, Parameters(input): Parameters<FrameworkInput>) -> String {
        let id = format!("fw_{}", short_id());
        let fw = Framework { id: id.clone(), name: input.name, version: input.version.unwrap_or_else(|| "1.0".into()), description: input.description.unwrap_or_default(), created_at: now() };
        let resp = json!({"framework_id": id, "name": fw.name, "version": fw.version});
        self.frameworks.lock().unwrap().insert(id, fw);
        resp.to_string()
    }

    #[tool(description = "List all registered compliance frameworks.")]
    async fn framework_list(&self) -> String {
        let fws = self.frameworks.lock().unwrap();
        let list: Vec<Value> = fws.values().map(|f| json!({"id": f.id, "name": f.name, "version": f.version})).collect();
        json!({"frameworks": list.len(), "items": list}).to_string()
    }

    // === Policies ===

    #[tool(description = "Create a compliance policy (data protection, access control, incident response, etc).")]
    async fn policy_create(&self, Parameters(input): Parameters<PolicyInput>) -> String {
        let id = format!("pol_{}", short_id());
        let pol = Policy { id: id.clone(), title: input.title, framework_id: input.framework_id, category: input.category, description: input.description, owner: input.owner, status: "active".into(), review_cycle_days: input.review_cycle_days.unwrap_or(365), last_reviewed: now(), created_at: now() };
        let resp = json!({"policy_id": id, "title": pol.title, "status": "active"});
        self.policies.lock().unwrap().insert(id, pol);
        resp.to_string()
    }

    #[tool(description = "List all policies with review status.")]
    async fn policy_list(&self) -> String {
        let pols = self.policies.lock().unwrap();
        let list: Vec<Value> = pols.values().map(|p| json!({"id": p.id, "title": p.title, "category": p.category, "owner": p.owner, "status": p.status, "framework_id": p.framework_id})).collect();
        json!({"policies": list.len(), "items": list}).to_string()
    }

    // === Controls ===

    #[tool(description = "Create a control (preventive, detective, corrective) linked to a policy.")]
    async fn control_create(&self, Parameters(input): Parameters<ControlInput>) -> String {
        let id = format!("ctrl_{}", short_id());
        let ctrl = Control { id: id.clone(), title: input.title, policy_id: input.policy_id, control_type: input.control_type, frequency: input.frequency, description: input.description, owner: input.owner, status: "active".into(), last_tested: None, created_at: now() };
        let resp = json!({"control_id": id, "title": ctrl.title, "type": ctrl.control_type});
        self.controls.lock().unwrap().insert(id, ctrl);
        resp.to_string()
    }

    #[tool(description = "List all controls with testing status.")]
    async fn control_list(&self) -> String {
        let ctrls = self.controls.lock().unwrap();
        let list: Vec<Value> = ctrls.values().map(|c| json!({"id": c.id, "title": c.title, "type": c.control_type, "frequency": c.frequency, "owner": c.owner, "status": c.status, "last_tested": c.last_tested, "policy_id": c.policy_id})).collect();
        json!({"controls": list.len(), "items": list}).to_string()
    }

    #[tool(description = "Mark a control as tested. Updates last_tested timestamp.")]
    async fn control_test(&self, Parameters(input): Parameters<IdInput>) -> String {
        let mut ctrls = self.controls.lock().unwrap();
        match ctrls.get_mut(&input.id) {
            Some(c) => { c.last_tested = Some(now()); json!({"control_id": input.id, "status": "tested", "last_tested": c.last_tested}).to_string() }
            None => json!({"error": "CONTROL_NOT_FOUND"}).to_string(),
        }
    }

    // === Audits ===

    #[tool(description = "Create an audit (internal, external, certification). Tracks scope, auditor, due date.")]
    async fn audit_create(&self, Parameters(input): Parameters<AuditInput>) -> String {
        let id = format!("aud_{}", short_id());
        let audit = Audit { id: id.clone(), title: input.title, framework_id: input.framework_id, scope: input.scope, auditor: input.auditor, status: "planned".into(), due_date: input.due_date, findings_count: 0, created_at: now() };
        let resp = json!({"audit_id": id, "title": audit.title, "status": "planned"});
        self.audits.lock().unwrap().insert(id, audit);
        resp.to_string()
    }

    #[tool(description = "List all audits with status and findings count.")]
    async fn audit_list(&self) -> String {
        let audits = self.audits.lock().unwrap();
        let findings = self.findings.lock().unwrap();
        let list: Vec<Value> = audits.values().map(|a| {
            let count = findings.iter().filter(|f| f.audit_id == a.id).count();
            json!({"id": a.id, "title": a.title, "status": a.status, "auditor": a.auditor, "due_date": a.due_date, "findings": count})
        }).collect();
        json!({"audits": list.len(), "items": list}).to_string()
    }

    // === Findings ===

    #[tool(description = "Record an audit finding (critical, high, medium, low). Links to audit and optionally to a control.")]
    async fn finding_create(&self, Parameters(input): Parameters<FindingInput>) -> String {
        let id = format!("find_{}", short_id());
        let finding = Finding { id: id.clone(), audit_id: input.audit_id, control_id: input.control_id, title: input.title, severity: input.severity, description: input.description, remediation: input.remediation, status: "open".into(), created_at: now() };
        let resp = json!({"finding_id": id, "title": finding.title, "severity": finding.severity, "status": "open"});
        self.findings.lock().unwrap().push(finding);
        resp.to_string()
    }

    #[tool(description = "Update finding status (open, in_progress, remediated, accepted, closed).")]
    async fn finding_update(&self, Parameters(input): Parameters<FindingUpdateInput>) -> String {
        let mut findings = self.findings.lock().unwrap();
        match findings.iter_mut().find(|f| f.id == input.finding_id) {
            Some(f) => { f.status = input.status.clone(); json!({"finding_id": input.finding_id, "status": input.status, "notes": input.notes}).to_string() }
            None => json!({"error": "FINDING_NOT_FOUND"}).to_string(),
        }
    }

    #[tool(description = "List findings, optionally filtered by audit or severity.")]
    async fn finding_list(&self) -> String {
        let findings = self.findings.lock().unwrap();
        let list: Vec<Value> = findings.iter().map(|f| json!({"id": f.id, "title": f.title, "severity": f.severity, "status": f.status, "audit_id": f.audit_id, "control_id": f.control_id})).collect();
        let open = findings.iter().filter(|f| f.status == "open").count();
        json!({"findings": list.len(), "open": open, "items": list}).to_string()
    }

    // === Evidence ===

    #[tool(description = "Collect evidence for a control (screenshot, log, report, attestation, config export).")]
    async fn evidence_collect(&self, Parameters(input): Parameters<EvidenceInput>) -> String {
        let id = format!("ev_{}", short_id());
        let ev = Evidence { id: id.clone(), control_id: input.control_id, title: input.title, evidence_type: input.evidence_type, url: input.url, notes: input.notes, collected_by: input.collected_by, collected_at: now() };
        let resp = json!({"evidence_id": id, "title": ev.title, "type": ev.evidence_type});
        self.evidence.lock().unwrap().push(ev);
        resp.to_string()
    }

    #[tool(description = "List evidence collected for a control.")]
    async fn evidence_list(&self, Parameters(input): Parameters<IdInput>) -> String {
        let evidence = self.evidence.lock().unwrap();
        let list: Vec<Value> = evidence.iter().filter(|e| e.control_id == input.id).map(|e| json!({"id": e.id, "title": e.title, "type": e.evidence_type, "collected_by": e.collected_by, "collected_at": e.collected_at})).collect();
        json!({"control_id": input.id, "evidence_count": list.len(), "items": list}).to_string()
    }

    // === Risk Assessment ===

    #[tool(description = "Create a risk assessment (likelihood 1-5 x impact 1-5 = score). Auto-calculates risk level.")]
    async fn risk_create(&self, Parameters(input): Parameters<RiskInput>) -> String {
        let id = format!("risk_{}", short_id());
        let score = input.likelihood * input.impact;
        let level = if score >= 20 { "critical" } else if score >= 12 { "high" } else if score >= 6 { "medium" } else { "low" };
        let risk = Risk { id: id.clone(), title: input.title, category: input.category, likelihood: input.likelihood, impact: input.impact, score, level: level.into(), description: input.description, owner: input.owner, mitigation: input.mitigation, status: "open".into(), created_at: now() };
        let resp = json!({"risk_id": id, "title": risk.title, "score": score, "level": level});
        self.risks.lock().unwrap().insert(id, risk);
        resp.to_string()
    }

    #[tool(description = "List all risks sorted by score (highest first). Shows risk matrix summary.")]
    async fn risk_list(&self) -> String {
        let risks = self.risks.lock().unwrap();
        let mut list: Vec<Value> = risks.values().map(|r| json!({"id": r.id, "title": r.title, "score": r.score, "level": r.level, "likelihood": r.likelihood, "impact": r.impact, "owner": r.owner, "status": r.status})).collect();
        list.sort_by(|a, b| b["score"].as_u64().unwrap_or(0).cmp(&a["score"].as_u64().unwrap_or(0)));
        let critical = risks.values().filter(|r| r.level == "critical").count();
        let high = risks.values().filter(|r| r.level == "high").count();
        json!({"risks": list.len(), "critical": critical, "high": high, "items": list}).to_string()
    }

    // === Gap Analysis ===

    #[tool(description = "Run gap analysis for a framework: which policies have controls, which controls have evidence, which are untested.")]
    async fn gap_analysis(&self, Parameters(input): Parameters<GapInput>) -> String {
        let policies = self.policies.lock().unwrap();
        let controls = self.controls.lock().unwrap();
        let evidence = self.evidence.lock().unwrap();
        let fw_policies: Vec<_> = policies.values().filter(|p| p.framework_id.as_deref() == Some(&input.framework_id)).collect();
        let mut gaps = Vec::new();
        for pol in &fw_policies {
            let pol_controls: Vec<_> = controls.values().filter(|c| c.policy_id == pol.id).collect();
            if pol_controls.is_empty() { gaps.push(json!({"type": "no_controls", "policy_id": pol.id, "policy_title": pol.title})); continue; }
            for ctrl in &pol_controls {
                let has_evidence = evidence.iter().any(|e| e.control_id == ctrl.id);
                if !has_evidence { gaps.push(json!({"type": "no_evidence", "control_id": ctrl.id, "control_title": ctrl.title})); }
                if ctrl.last_tested.is_none() { gaps.push(json!({"type": "untested", "control_id": ctrl.id, "control_title": ctrl.title})); }
            }
        }
        let coverage = if fw_policies.is_empty() { 0.0 } else { ((fw_policies.len() as f64 - gaps.iter().filter(|g| g["type"] == "no_controls").count() as f64) / fw_policies.len() as f64 * 100.0).round() };
        json!({"framework_id": input.framework_id, "policies": fw_policies.len(), "gaps_found": gaps.len(), "control_coverage_pct": coverage, "gaps": gaps}).to_string()
    }

    // === Training ===

    #[tool(description = "Create compliance training requirement (GDPR awareness, security, etc). Assign to users.")]
    async fn training_create(&self, Parameters(input): Parameters<TrainingInput>) -> String {
        let id = format!("trn_{}", short_id());
        let trn = Training { id: id.clone(), title: input.title, framework_id: input.framework_id, required_by: input.required_by, assignees: input.assignees.clone(), completed: vec![], created_at: now() };
        let resp = json!({"training_id": id, "title": trn.title, "assignees": input.assignees.len()});
        self.trainings.lock().unwrap().insert(id, trn);
        resp.to_string()
    }

    #[tool(description = "Mark training as completed by a user.")]
    async fn training_complete(&self, Parameters(input): Parameters<TrainingCompleteInput>) -> String {
        let mut trainings = self.trainings.lock().unwrap();
        match trainings.get_mut(&input.training_id) {
            Some(t) => {
                if !t.completed.contains(&input.user) { t.completed.push(input.user.clone()); }
                let pct = (t.completed.len() as f64 / t.assignees.len() as f64 * 100.0).round();
                json!({"training_id": input.training_id, "user": input.user, "completion_pct": pct, "completed": t.completed.len(), "total": t.assignees.len()}).to_string()
            }
            None => json!({"error": "TRAINING_NOT_FOUND"}).to_string(),
        }
    }

    #[tool(description = "List training requirements with completion rates.")]
    async fn training_list(&self) -> String {
        let trainings = self.trainings.lock().unwrap();
        let list: Vec<Value> = trainings.values().map(|t| {
            let pct = if t.assignees.is_empty() { 0.0 } else { (t.completed.len() as f64 / t.assignees.len() as f64 * 100.0).round() };
            json!({"id": t.id, "title": t.title, "required_by": t.required_by, "completion_pct": pct, "completed": t.completed.len(), "total": t.assignees.len()})
        }).collect();
        json!({"trainings": list.len(), "items": list}).to_string()
    }

    // === DSAR (Data Subject Access Requests - GDPR) ===

    #[tool(description = "Create a DSAR (Data Subject Access Request) for GDPR compliance. Types: access, erasure, portability, rectification, restriction.")]
    async fn dsar_create(&self, Parameters(input): Parameters<DsarInput>) -> String {
        let id = format!("dsar_{}", short_id());
        let due = chrono::Utc::now() + chrono::Duration::days(30);
        let dsar = Dsar { id: id.clone(), request_type: input.request_type, subject_name: input.subject_name, subject_email: input.subject_email, details: input.details, status: "received".into(), due_date: due.to_rfc3339(), created_at: now() };
        let resp = json!({"dsar_id": id, "type": dsar.request_type, "due_date": dsar.due_date, "status": "received"});
        self.dsars.lock().unwrap().insert(id, dsar);
        resp.to_string()
    }

    #[tool(description = "Update DSAR status (received, in_progress, completed, denied).")]
    async fn dsar_update(&self, Parameters(input): Parameters<DsarUpdateInput>) -> String {
        let mut dsars = self.dsars.lock().unwrap();
        match dsars.get_mut(&input.dsar_id) {
            Some(d) => { d.status = input.status.clone(); json!({"dsar_id": input.dsar_id, "status": input.status}).to_string() }
            None => json!({"error": "DSAR_NOT_FOUND"}).to_string(),
        }
    }

    #[tool(description = "List all DSARs with status and SLA compliance (30-day GDPR deadline).")]
    async fn dsar_list(&self) -> String {
        let dsars = self.dsars.lock().unwrap();
        let list: Vec<Value> = dsars.values().map(|d| json!({"id": d.id, "type": d.request_type, "subject": d.subject_name, "status": d.status, "due_date": d.due_date, "created_at": d.created_at})).collect();
        let overdue = dsars.values().filter(|d| d.status != "completed" && d.due_date < now()).count();
        json!({"dsars": list.len(), "overdue": overdue, "items": list}).to_string()
    }

    // === Incidents ===

    #[tool(description = "Report a compliance/security incident (data breach, unauthorized access, policy violation).")]
    async fn incident_create(&self, Parameters(input): Parameters<IncidentInput>) -> String {
        let id = format!("inc_{}", short_id());
        let inc = Incident { id: id.clone(), title: input.title, severity: input.severity, description: input.description, affected_systems: input.affected_systems, reported_by: input.reported_by, status: "reported".into(), created_at: now() };
        let resp = json!({"incident_id": id, "title": inc.title, "severity": inc.severity, "status": "reported"});
        self.incidents.lock().unwrap().insert(id, inc);
        resp.to_string()
    }

    #[tool(description = "Update incident status (reported, investigating, contained, resolved, closed).")]
    async fn incident_update(&self, Parameters(input): Parameters<IncidentUpdateInput>) -> String {
        let mut incidents = self.incidents.lock().unwrap();
        match incidents.get_mut(&input.incident_id) {
            Some(i) => { i.status = input.status.clone(); json!({"incident_id": input.incident_id, "status": input.status}).to_string() }
            None => json!({"error": "INCIDENT_NOT_FOUND"}).to_string(),
        }
    }

    #[tool(description = "List all incidents with severity and status.")]
    async fn incident_list(&self) -> String {
        let incidents = self.incidents.lock().unwrap();
        let list: Vec<Value> = incidents.values().map(|i| json!({"id": i.id, "title": i.title, "severity": i.severity, "status": i.status, "affected_systems": i.affected_systems, "created_at": i.created_at})).collect();
        let open = incidents.values().filter(|i| i.status != "closed" && i.status != "resolved").count();
        json!({"incidents": list.len(), "open": open, "items": list}).to_string()
    }

    // === Dashboard ===

    #[tool(description = "Compliance dashboard: framework coverage, open findings, risk summary, overdue DSARs, incident count.")]
    async fn dashboard(&self) -> String {
        let policies = self.policies.lock().unwrap().len();
        let controls = self.controls.lock().unwrap().len();
        let findings = self.findings.lock().unwrap();
        let open_findings = findings.iter().filter(|f| f.status == "open").count();
        let critical_findings = findings.iter().filter(|f| f.severity == "critical" && f.status == "open").count();
        drop(findings);
        let risks = self.risks.lock().unwrap();
        let critical_risks = risks.values().filter(|r| r.level == "critical").count();
        drop(risks);
        let dsars = self.dsars.lock().unwrap();
        let overdue_dsars = dsars.values().filter(|d| d.status != "completed" && d.due_date < now()).count();
        drop(dsars);
        let open_incidents = self.incidents.lock().unwrap().values().filter(|i| i.status != "closed" && i.status != "resolved").count();
        let frameworks = self.frameworks.lock().unwrap().len();
        json!({"frameworks": frameworks, "policies": policies, "controls": controls, "open_findings": open_findings, "critical_findings": critical_findings, "critical_risks": critical_risks, "overdue_dsars": overdue_dsars, "open_incidents": open_incidents}).to_string()
    }
}

adk_mcp_sdk::mcp_2026_server! {
    server: ComplianceServer,
    task_tools: ["evidence_collect"],
    approval_tools: ["framework_create", "policy_create", "control_create", "audit_create", "finding_create", "finding_update", "risk_create", "training_create", "dsar_create", "dsar_update", "incident_create", "incident_update"],
    cache_ttl_ms: 60_000,
}
