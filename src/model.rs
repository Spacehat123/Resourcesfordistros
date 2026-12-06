use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ForgeConfig {
    pub project: ProjectConfig,
    #[serde(default)]
    pub runtimes: RuntimesConfig,
    #[serde(default)]
    pub system: SystemConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProjectConfig {
    pub name: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RuntimesConfig {
    pub node: Option<String>,
    pub python: Option<String>,
    pub rust: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct SystemConfig {
    pub packages: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Verified,
    Inferred,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: String,
    pub observed_value: Option<String>,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Node,
    Rust,
    Python,
    System,
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requirement {
    pub id: String,
    pub ecosystem: Ecosystem,
    pub constraint: String,
    pub origin: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancyKind {
    Missing,
    VersionMismatch,
    LockfileDrift,
    InstalledDrift,
    NameInvalid,
    Conflict,
    Unverified,
    Shadowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discrepancy {
    pub requirement_id: String,
    pub severity: Severity,
    pub kind: DiscrepancyKind,
    pub message: String,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub id: Option<String>,
    pub name: Option<String>,
    pub version_id: Option<String>,
    pub id_like: Vec<String>,
    pub distro_family: String,
    pub arch: String,
    pub kernel: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeManager {
    System,
    Rustup,
    Nvm,
    Fnm,
    Mise,
    Pyenv,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCandidate {
    pub path: PathBuf,
    pub resolved_path: Option<PathBuf>,
    pub version: Option<String>,
    pub manager: RuntimeManager,
    pub is_shim: bool,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedRuntime {
    pub name: String,
    pub command: String,
    pub active: Option<RuntimeCandidate>,
    pub candidates: Vec<RuntimeCandidate>,
    pub shadowed: bool,
    pub raw_version_output: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManagerInfo {
    pub name: String,
    pub kind: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemPackageStatus {
    Installed { version: Option<String> },
    Missing,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Active,
    Inactive,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildToolInfo {
    pub command: String,
    pub resolved_path: Option<PathBuf>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub os: OsInfo,
    pub path_entries: Vec<PathBuf>,
    pub runtimes: BTreeMap<String, DetectedRuntime>,
    pub package_managers: Vec<PackageManagerInfo>,
    #[serde(default)]
    pub system_packages: BTreeMap<String, SystemPackageStatus>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceStatus>,
    #[serde(default)]
    pub build_tools: BTreeMap<String, BuildToolInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDependencyReport {
    pub name: String,
    pub group: String,
    pub required: String,
    pub installed_version: Option<String>,
    pub installed_status: String,
    pub compatibility: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootIssueReport {
    pub kind: String,
    pub group: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootValidationReport {
    pub status: String,
    pub issues: Vec<RootIssueReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedEntryReport {
    pub name: String,
    pub required: Option<String>,
    pub locked_version: Option<String>,
    pub status: String,
    pub compatibility: Option<String>,
    pub installation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLockfileReport {
    pub status: String,
    pub version: Option<u32>,
    pub error: Option<String>,
    pub root_validation: Option<RootValidationReport>,
    pub locked_dependencies: Vec<LockedEntryReport>,
    pub locked_dev_dependencies: Vec<LockedEntryReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProjectInspection {
    pub engines_node: Option<String>,
    #[serde(default)]
    pub nvmrc: Option<String>,
    #[serde(default)]
    pub package_manager: String,
    #[serde(default)]
    pub secondary_lockfile: Option<String>,
    pub scripts: BTreeMap<String, String>,
    pub node_modules_found: bool,
    pub dependencies: Vec<NodeDependencyReport>,
    pub dev_dependencies: Vec<NodeDependencyReport>,
    pub lockfile: NodeLockfileReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustProjectInspection {
    pub package_name: Option<String>,
    pub rust_version: Option<String>,
    pub toolchain_channel: Option<String>,
    pub lockfile_found: bool,
    pub lockfile_version: Option<u32>,
    pub locked_packages_count: usize,
    pub dependencies: BTreeMap<String, String>,
    pub dev_dependencies: BTreeMap<String, String>,
    pub missing_from_lockfile: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonProjectInspection {
    pub project_name: Option<String>,
    pub requires_python: Option<String>,
    pub python_version_file: Option<String>,
    pub lockfile: Option<String>,
    pub venv_found: bool,
    pub venv_path: Option<PathBuf>,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProjectInspection {
    pub required_packages: Vec<String>,
    pub required_services: Vec<String>,
    pub dockerfile_found: bool,
    pub compose_file_found: bool,
    pub exposed_ports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectProfile {
    pub name: String,
    pub root: PathBuf,
    pub config_path: PathBuf,
    pub ecosystems: Vec<Ecosystem>,
    pub requirements: Vec<Requirement>,
    pub node: Option<NodeProjectInspection>,
    #[serde(default)]
    pub rust: Option<RustProjectInspection>,
    #[serde(default)]
    pub python: Option<PythonProjectInspection>,
    #[serde(default)]
    pub system: Option<SystemProjectInspection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCheck {
    pub name: String,
    pub required: String,
    pub detected: Option<String>,
    pub status: String,
    pub binary_path: Option<PathBuf>,
    pub manager: Option<RuntimeManager>,
    pub shadowed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    ReadOnly,
    ProjectWrite,
    UserEnvWrite,
    UntrustedScriptExecution,
    SystemPrivileged,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    InstallRuntime,
    InstallDependencies,
    SyncLockfile,
    InstallSystemPackage,
    StartService,
    WriteConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompensatingAction {
    pub description: String,
    pub command: Vec<String>,
    pub requires_separate_authorization: bool,
    pub risk_level: RiskLevel,
    pub executes_scripts: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanAction {
    pub id: String,
    pub depends_on: Vec<String>,
    pub kind: ActionKind,
    pub target: String,
    pub command: Vec<String>,
    pub reason: String,
    pub risk_level: RiskLevel,
    pub executes_scripts: bool,
    pub compensating_action: Option<CompensatingAction>,
    pub verification_step: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentPlan {
    pub plan_id: String,
    pub project_root: PathBuf,
    pub host_fingerprint: String,
    pub manifest_hash: String,
    pub actions: Vec<PlanAction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    Succeeded,
    Failed,
    Skipped,
    Compensated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRecord {
    pub verified: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionExecutionRecord {
    pub action_id: String,
    pub outcome: ActionOutcome,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub verification: Option<VerificationRecord>,
    pub compensation_offered: Option<CompensatingAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub schema_version: String,
    pub plan_id: String,
    pub dry_run: bool,
    pub preflight_ok: bool,
    pub records: Vec<ActionExecutionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeSnapshot {
    pub schema_version: String,
    pub project_name: String,
    pub host_fingerprint: String,
    pub manifest_hash: String,
    pub discrepancy_count: usize,
    pub integrity_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftItem {
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub schema_version: String,
    pub project_name: String,
    pub snapshot_found: bool,
    pub snapshot_integrity_valid: bool,
    pub drift_detected: bool,
    pub drifts: Vec<DriftItem>,
    pub discrepancies: Vec<Discrepancy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionReport {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub project: ProjectProfile,
    pub host: HostProfile,
    pub runtime_checks: Vec<RuntimeCheck>,
    pub discrepancies: Vec<Discrepancy>,
    #[serde(default)]
    pub plan: Option<EnvironmentPlan>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}
