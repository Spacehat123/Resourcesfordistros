use crate::host::{
    check_system_package, check_systemd_service, is_valid_system_identifier, CommandOutput,
    CommandRunner,
};
use crate::model::{
    ActionExecutionRecord, ActionKind, ActionOutcome, CompensatingAction, EnvironmentPlan,
    ExecutionReport, HostProfile, PlanAction, RiskLevel, ServiceStatus, SystemPackageStatus,
    VerificationRecord,
};
use crate::planner::{compute_host_fingerprint, compute_manifest_hash, validate_plan_integrity};
use std::collections::HashSet;
use std::path::Path;

pub trait PrivilegeEscalator: Send + Sync {
    fn run_privileged(&self, program: &str, args: &[&str]) -> Option<CommandOutput>;
}

pub struct RealPrivilegeEscalator;

impl PrivilegeEscalator for RealPrivilegeEscalator {
    fn run_privileged(&self, program: &str, args: &[&str]) -> Option<CommandOutput> {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push(program);
        full_args.extend_from_slice(args);
        let output = std::process::Command::new("sudo")
            .args(&full_args)
            .output()
            .ok()?;
        Some(CommandOutput {
            success: output.status.success(),
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConsentPolicy {
    pub dry_run: bool,
    pub approve_project_writes: bool,
    pub approve_user_env: bool,
    pub approve_scripts: bool,
    pub approve_system: bool,
    pub approve_destructive: bool,
    pub approve_compensation: bool,
}

impl ConsentPolicy {
    pub fn is_authorized(&self, action: &PlanAction) -> Result<(), &'static str> {
        if action.executes_scripts && !self.approve_scripts {
            return Err("Refused: action executes lifecycle scripts (--approve-scripts required)");
        }
        match action.risk_level {
            RiskLevel::ReadOnly => Ok(()),
            RiskLevel::ProjectWrite => {
                if self.approve_project_writes {
                    Ok(())
                } else {
                    Err("Refused: ProjectWrite not authorized (--approve-project-writes or --yes)")
                }
            }
            RiskLevel::UserEnvWrite => {
                if self.approve_user_env {
                    Ok(())
                } else {
                    Err("Refused: UserEnvWrite not authorized (--approve-user-env or --yes)")
                }
            }
            RiskLevel::UntrustedScriptExecution => {
                if self.approve_scripts {
                    Ok(())
                } else {
                    Err("Refused: UntrustedScriptExecution not authorized (--approve-scripts)")
                }
            }
            RiskLevel::SystemPrivileged => {
                if self.approve_system {
                    Ok(())
                } else {
                    Err("Refused: SystemPrivileged not authorized (--approve-system)")
                }
            }
            RiskLevel::Destructive => {
                if self.approve_destructive {
                    Ok(())
                } else {
                    Err("Refused: Destructive action not authorized")
                }
            }
        }
    }

    pub fn is_compensation_authorized(&self, comp: &CompensatingAction) -> Result<(), &'static str> {
        if !self.approve_compensation {
            return Err("Refused: compensation not authorized (--approve-compensation required)");
        }
        if comp.executes_scripts && !self.approve_scripts {
            return Err(
                "Refused: compensating action executes lifecycle scripts (--approve-scripts required)",
            );
        }
        match comp.risk_level {
            RiskLevel::ReadOnly => Ok(()),
            RiskLevel::ProjectWrite => {
                if self.approve_project_writes {
                    Ok(())
                } else {
                    Err(
                        "Refused: compensation ProjectWrite not authorized (--approve-project-writes or --yes)",
                    )
                }
            }
            RiskLevel::UserEnvWrite => {
                if self.approve_user_env {
                    Ok(())
                } else {
                    Err(
                        "Refused: compensation UserEnvWrite not authorized (--approve-user-env or --yes)",
                    )
                }
            }
            RiskLevel::UntrustedScriptExecution => {
                if self.approve_scripts {
                    Ok(())
                } else {
                    Err(
                        "Refused: compensation UntrustedScriptExecution not authorized (--approve-scripts)",
                    )
                }
            }
            RiskLevel::SystemPrivileged => {
                if self.approve_system {
                    Ok(())
                } else {
                    Err(
                        "Refused: compensation SystemPrivileged not authorized (--approve-system)",
                    )
                }
            }
            RiskLevel::Destructive => {
                if self.approve_destructive {
                    Ok(())
                } else {
                    Err("Refused: compensation Destructive action not authorized")
                }
            }
        }
    }
}

pub fn verify_action_default(
    action: &PlanAction,
    runner: &dyn CommandRunner,
    project_dir: &Path,
    distro_family: &str,
) -> VerificationRecord {
    match action.kind {
        ActionKind::InstallRuntime => {
            if let Some(target) = action.verification_step.strip_prefix("verify:runtime:") {
                let cmd = match target {
                    "node" => "node",
                    "python" => "python3",
                    "rust" => "rustc",
                    _ => target,
                };
                return match runner.run(cmd, &["--version"]) {
                    Some(out)
                        if out.success
                            && (!out.stdout.trim().is_empty() || !out.stderr.trim().is_empty()) =>
                    {
                        let ver = if out.stdout.trim().is_empty() {
                            out.stderr.trim()
                        } else {
                            out.stdout.trim()
                        };
                        VerificationRecord {
                            verified: true,
                            detail: format!("{cmd} verified: {ver}"),
                        }
                    }
                    _ => VerificationRecord {
                        verified: false,
                        detail: format!("{cmd} --version check failed after action"),
                    },
                };
            }
        }
        ActionKind::InstallDependencies | ActionKind::SyncLockfile => {
            match action.verification_step.as_str() {
                "verify:deps:node" => {
                    let ok = project_dir.join("node_modules").is_dir();
                    return VerificationRecord {
                        verified: ok,
                        detail: if ok {
                            "node_modules directory verified".to_string()
                        } else {
                            "node_modules directory not found after action".to_string()
                        },
                    };
                }
                "verify:deps:python" => {
                    let ok = project_dir.join(".venv").is_dir();
                    return VerificationRecord {
                        verified: ok,
                        detail: if ok {
                            ".venv directory verified".to_string()
                        } else {
                            ".venv directory not found after action".to_string()
                        },
                    };
                }
                "verify:deps:rust" => {
                    let lock_exists = project_dir.join("Cargo.lock").is_file();
                    if !lock_exists {
                        return VerificationRecord {
                            verified: false,
                            detail: "Cargo.lock not found after action".to_string(),
                        };
                    }
                    let manifest = project_dir.join("Cargo.toml");
                    if manifest.is_file() {
                        let manifest_str = manifest.to_string_lossy();
                        let meta_ok = runner
                            .run(
                                "cargo",
                                &[
                                    "metadata",
                                    "--offline",
                                    "--no-deps",
                                    "--manifest-path",
                                    manifest_str.as_ref(),
                                ],
                            )
                            .is_some_and(|o| o.success);
                        return VerificationRecord {
                            verified: meta_ok,
                            detail: if meta_ok {
                                "Cargo.lock and cargo metadata verified".to_string()
                            } else {
                                "cargo metadata --offline --no-deps failed after action".to_string()
                            },
                        };
                    }
                    return VerificationRecord {
                        verified: true,
                        detail: "Cargo.lock verified".to_string(),
                    };
                }
                _ => {}
            }
        }
        ActionKind::InstallSystemPackage => {
            if let Some(pkg) = action
                .verification_step
                .strip_prefix("verify:system:")
                .or_else(|| action.verification_step.strip_prefix("verify:pkg:"))
            {
                if !is_valid_system_identifier(pkg) {
                    return VerificationRecord {
                        verified: false,
                        detail: format!("Invalid system package identifier '{pkg}'"),
                    };
                }
                return match check_system_package(distro_family, pkg, runner) {
                    SystemPackageStatus::Installed { version } => VerificationRecord {
                        verified: true,
                        detail: format!(
                            "System package '{pkg}' verified{}",
                            version
                                .as_deref()
                                .map(|v| format!(" ({v})"))
                                .unwrap_or_default()
                        ),
                    },
                    SystemPackageStatus::Missing => VerificationRecord {
                        verified: false,
                        detail: format!("System package '{pkg}' still missing after action"),
                    },
                    SystemPackageStatus::Unverified => VerificationRecord {
                        verified: false,
                        detail: format!(
                            "Could not verify system package '{pkg}' on distro '{distro_family}'"
                        ),
                    },
                };
            }
        }
        ActionKind::StartService => {
            if let Some(svc) = action.verification_step.strip_prefix("verify:service:") {
                if !is_valid_system_identifier(svc) {
                    return VerificationRecord {
                        verified: false,
                        detail: format!("Invalid service identifier '{svc}'"),
                    };
                }
                return match check_systemd_service(svc, runner) {
                    ServiceStatus::Active => VerificationRecord {
                        verified: true,
                        detail: format!("Service '{svc}' is active"),
                    },
                    ServiceStatus::Inactive => VerificationRecord {
                        verified: false,
                        detail: format!("Service '{svc}' is not active after action"),
                    },
                    ServiceStatus::Unverified => VerificationRecord {
                        verified: false,
                        detail: format!("Could not verify service '{svc}' via systemctl"),
                    },
                };
            }
        }
        ActionKind::WriteConfig => {}
    }

    VerificationRecord {
        verified: false,
        detail: format!(
            "Unverified: no verifier implemented for '{}' ({:?})",
            action.verification_step, action.kind
        ),
    }
}

pub fn execute_plan(
    plan: &EnvironmentPlan,
    current_host: &HostProfile,
    project_dir: &Path,
    policy: &ConsentPolicy,
    runner: &dyn CommandRunner,
    escalator: &dyn PrivilegeEscalator,
) -> ExecutionReport {
    let current_host_fp = compute_host_fingerprint(current_host);
    let current_manifest_hash = compute_manifest_hash(project_dir);

    if current_host_fp != plan.host_fingerprint
        || current_manifest_hash != plan.manifest_hash
        || validate_plan_integrity(plan, project_dir).is_err()
    {
        return ExecutionReport {
            schema_version: "1.0".to_string(),
            plan_id: plan.plan_id.clone(),
            dry_run: policy.dry_run,
            preflight_ok: false,
            records: Vec::new(),
        };
    }

    let mut failed_or_skipped: HashSet<String> = HashSet::new();
    let mut records = Vec::with_capacity(plan.actions.len());

    for action in &plan.actions {
        if action
            .depends_on
            .iter()
            .any(|dep| failed_or_skipped.contains(dep))
        {
            failed_or_skipped.insert(action.id.clone());
            records.push(ActionExecutionRecord {
                action_id: action.id.clone(),
                outcome: ActionOutcome::Skipped,
                exit_code: None,
                stdout: String::new(),
                stderr: "Halted: upstream dependency did not succeed".to_string(),
                verification: None,
                compensation_offered: None,
            });
            continue;
        }

        if let Err(reason) = policy.is_authorized(action) {
            failed_or_skipped.insert(action.id.clone());
            records.push(ActionExecutionRecord {
                action_id: action.id.clone(),
                outcome: ActionOutcome::Skipped,
                exit_code: None,
                stdout: String::new(),
                stderr: reason.to_string(),
                verification: None,
                compensation_offered: None,
            });
            continue;
        }

        if policy.dry_run {
            records.push(ActionExecutionRecord {
                action_id: action.id.clone(),
                outcome: ActionOutcome::Skipped,
                exit_code: Some(0),
                stdout: format!("[dry-run] would run: {}", action.command.join(" ")),
                stderr: String::new(),
                verification: None,
                compensation_offered: None,
            });
            continue;
        }

        let Some((program, args)) = action.command.split_first() else {
            failed_or_skipped.insert(action.id.clone());
            records.push(ActionExecutionRecord {
                action_id: action.id.clone(),
                outcome: ActionOutcome::Failed,
                exit_code: None,
                stdout: String::new(),
                stderr: "Empty command in PlanAction".to_string(),
                verification: None,
                compensation_offered: action.compensating_action.clone(),
            });
            continue;
        };

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let cmd_out = if action.risk_level == RiskLevel::SystemPrivileged {
            escalator.run_privileged(program, &arg_refs)
        } else {
            runner.run(program, &arg_refs)
        };

        match cmd_out {
            Some(out) if out.success => {
                let verification = verify_action_default(
                    action,
                    runner,
                    project_dir,
                    &current_host.os.distro_family,
                );
                if verification.verified {
                    records.push(ActionExecutionRecord {
                        action_id: action.id.clone(),
                        outcome: ActionOutcome::Succeeded,
                        exit_code: out.exit_code,
                        stdout: out.stdout,
                        stderr: out.stderr,
                        verification: Some(verification),
                        compensation_offered: None,
                    });
                } else {
                    failed_or_skipped.insert(action.id.clone());
                    records.push(ActionExecutionRecord {
                        action_id: action.id.clone(),
                        outcome: ActionOutcome::Failed,
                        exit_code: out.exit_code,
                        stdout: out.stdout,
                        stderr: format!("Post-action verification failed: {}", verification.detail),
                        verification: Some(verification),
                        compensation_offered: action.compensating_action.clone(),
                    });
                }
            }
            Some(out) => {
                failed_or_skipped.insert(action.id.clone());
                let mut outcome = ActionOutcome::Failed;
                if let Some(comp) = &action.compensating_action
                    && policy.is_compensation_authorized(comp).is_ok()
                    && let Some((cp, cargs)) = comp.command.split_first()
                {
                    let c_refs: Vec<&str> = cargs.iter().map(String::as_str).collect();
                    let comp_out = if comp.risk_level == RiskLevel::SystemPrivileged {
                        escalator.run_privileged(cp, &c_refs)
                    } else {
                        runner.run(cp, &c_refs)
                    };
                    if comp_out.is_some_and(|co| co.success) {
                        outcome = ActionOutcome::Compensated;
                    }
                }
                records.push(ActionExecutionRecord {
                    action_id: action.id.clone(),
                    outcome,
                    exit_code: out.exit_code,
                    stdout: out.stdout,
                    stderr: out.stderr,
                    verification: None,
                    compensation_offered: action.compensating_action.clone(),
                });
            }
            None => {
                failed_or_skipped.insert(action.id.clone());
                records.push(ActionExecutionRecord {
                    action_id: action.id.clone(),
                    outcome: ActionOutcome::Failed,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: format!("Failed to spawn command: {program}"),
                    verification: None,
                    compensation_offered: action.compensating_action.clone(),
                });
            }
        }
    }

    ExecutionReport {
        schema_version: "1.0".to_string(),
        plan_id: plan.plan_id.clone(),
        dry_run: policy.dry_run,
        preflight_ok: true,
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ActionKind, CompensatingAction, OsInfo};
    use std::collections::{BTreeMap, HashMap};
    use std::path::PathBuf;

    struct MockRunner {
        outcomes: HashMap<String, CommandOutput>,
    }
    impl MockRunner {
        fn new() -> Self {
            Self {
                outcomes: HashMap::new(),
            }
        }
        fn set(&mut self, program: &str, success: bool, stdout: &str) {
            self.outcomes.insert(
                program.to_string(),
                CommandOutput {
                    success,
                    exit_code: Some(if success { 0 } else { 1 }),
                    stdout: stdout.to_string(),
                    stderr: if success { "" } else { "err" }.to_string(),
                },
            );
        }
    }
    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, _args: &[&str]) -> Option<CommandOutput> {
            self.outcomes.get(program).cloned()
        }
    }

    struct MockEscalator(bool);
    impl PrivilegeEscalator for MockEscalator {
        fn run_privileged(&self, _program: &str, _args: &[&str]) -> Option<CommandOutput> {
            Some(CommandOutput {
                success: self.0,
                exit_code: Some(if self.0 { 0 } else { 1 }),
                stdout: String::new(),
                stderr: if self.0 { "" } else { "sudo denied" }.to_string(),
            })
        }
    }

    fn host() -> HostProfile {
        HostProfile {
            os: OsInfo {
                id: Some("arch".into()),
                name: None,
                version_id: None,
                id_like: vec![],
                distro_family: "arch".into(),
                arch: "x86_64".into(),
                kernel: None,
            },
            path_entries: vec![],
            runtimes: BTreeMap::new(),
            package_managers: vec![],
            system_packages: BTreeMap::new(),
            services: BTreeMap::new(),
            build_tools: BTreeMap::new(),
        }
    }

    #[test]
    fn rejects_stale_plan_preflight() {
        let h = host();
        let dir = PathBuf::from("/tmp/nonexistent-exec-test");
        let plan = EnvironmentPlan {
            plan_id: "p1".into(),
            project_root: dir.clone(),
            host_fingerprint: "stale-fp".into(),
            manifest_hash: compute_manifest_hash(&dir),
            actions: vec![],
        };
        let report = execute_plan(
            &plan,
            &h,
            &dir,
            &ConsentPolicy::default(),
            &MockRunner::new(),
            &MockEscalator(false),
        );
        assert!(!report.preflight_ok);
    }

    #[test]
    fn gates_scripts_and_halts_dependents_on_failure() {
        let h = host();
        let dir = PathBuf::from("/tmp/nonexistent-exec-test-2");
        let plan = EnvironmentPlan {
            plan_id: "p2".into(),
            project_root: dir.clone(),
            host_fingerprint: compute_host_fingerprint(&h),
            manifest_hash: compute_manifest_hash(&dir),
            actions: vec![
                PlanAction {
                    id: "step1".into(),
                    depends_on: vec![],
                    kind: ActionKind::InstallRuntime,
                    target: "node".into(),
                    command: vec!["fnm".into(), "install".into(), "22".into()],
                    reason: "missing".into(),
                    risk_level: RiskLevel::UserEnvWrite,
                    executes_scripts: false,
                    compensating_action: Some(CompensatingAction {
                        description: "undo".into(),
                        command: vec!["fnm".into(), "uninstall".into(), "22".into()],
                        requires_separate_authorization: true,
                        risk_level: RiskLevel::UserEnvWrite,
                        executes_scripts: false,
                    }),
                    verification_step: "verify:runtime:node".into(),
                },
                PlanAction {
                    id: "step2".into(),
                    depends_on: vec!["step1".into()],
                    kind: ActionKind::InstallDependencies,
                    target: "npm".into(),
                    command: vec!["npm".into(), "ci".into()],
                    reason: "drift".into(),
                    risk_level: RiskLevel::ProjectWrite,
                    executes_scripts: true,
                    compensating_action: None,
                    verification_step: "verify:deps:node".into(),
                },
            ],
        };

        // 1. Script gating when step1 succeeds
        let mut runner = MockRunner::new();
        runner.set("fnm", true, "installed");
        runner.set("node", true, "v22.0.0");
        let policy = ConsentPolicy {
            approve_user_env: true,
            approve_project_writes: true,
            approve_scripts: false,
            ..Default::default()
        };
        let rep = execute_plan(&plan, &h, &dir, &policy, &runner, &MockEscalator(false));
        assert!(rep.preflight_ok);
        assert_eq!(rep.records[0].outcome, ActionOutcome::Succeeded);
        assert_eq!(rep.records[1].outcome, ActionOutcome::Skipped);
        assert!(rep.records[1].stderr.contains("--approve-scripts"));

        // 2. Mid-plan failure halts step2 and offers compensation without running it
        let mut fail_runner = MockRunner::new();
        fail_runner.set("fnm", false, "");
        let rep2 = execute_plan(&plan, &h, &dir, &policy, &fail_runner, &MockEscalator(false));
        assert_eq!(rep2.records[0].outcome, ActionOutcome::Failed);
        assert!(rep2.records[0].compensation_offered.is_some());
        assert_eq!(rep2.records[1].outcome, ActionOutcome::Skipped);
    }

    #[test]
    fn rejects_project_root_mismatch_and_invalid_graph_preflight() {
        let h = host();
        let dir = PathBuf::from("/tmp/nonexistent-exec-test-root-a");
        let other_dir = PathBuf::from("/tmp/nonexistent-exec-test-root-b");
        let plan = EnvironmentPlan {
            plan_id: "p-mismatch".into(),
            project_root: other_dir,
            host_fingerprint: compute_host_fingerprint(&h),
            manifest_hash: compute_manifest_hash(&dir),
            actions: vec![],
        };
        let rep = execute_plan(
            &plan,
            &h,
            &dir,
            &ConsentPolicy::default(),
            &MockRunner::new(),
            &MockEscalator(false),
        );
        assert!(!rep.preflight_ok);

        // Out-of-order dependency graph in plan.actions also fails preflight
        let bad_order = EnvironmentPlan {
            plan_id: "p-order".into(),
            project_root: dir.clone(),
            host_fingerprint: compute_host_fingerprint(&h),
            manifest_hash: compute_manifest_hash(&dir),
            actions: vec![
                PlanAction {
                    id: "b".into(),
                    depends_on: vec!["a".into()],
                    kind: ActionKind::WriteConfig,
                    target: "b".into(),
                    command: vec!["true".into()],
                    reason: "".into(),
                    risk_level: RiskLevel::ProjectWrite,
                    executes_scripts: false,
                    compensating_action: None,
                    verification_step: "".into(),
                },
                PlanAction {
                    id: "a".into(),
                    depends_on: vec![],
                    kind: ActionKind::WriteConfig,
                    target: "a".into(),
                    command: vec!["true".into()],
                    reason: "".into(),
                    risk_level: RiskLevel::ProjectWrite,
                    executes_scripts: false,
                    compensating_action: None,
                    verification_step: "".into(),
                },
            ],
        };
        let rep_order = execute_plan(
            &bad_order,
            &h,
            &dir,
            &ConsentPolicy::default(),
            &MockRunner::new(),
            &MockEscalator(false),
        );
        assert!(!rep_order.preflight_ok);
    }

    #[test]
    fn verifies_all_action_kinds_and_rejects_unknown_verification() {
        let dir = std::env::temp_dir().join(format!("forge-verify-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let empty_runner = MockRunner::new();

        // Unknown verification_step must NEVER default to verified: true
        let unknown_action = PlanAction {
            id: "u".into(),
            depends_on: vec![],
            kind: ActionKind::WriteConfig,
            target: "x".into(),
            command: vec!["true".into()],
            reason: "".into(),
            risk_level: RiskLevel::ProjectWrite,
            executes_scripts: false,
            compensating_action: None,
            verification_step: "verify:unknown:thing".into(),
        };
        assert!(!verify_action_default(&unknown_action, &empty_runner, &dir, "arch").verified);

        // Node deps: missing node_modules -> false, present -> true
        let node_action = PlanAction {
            kind: ActionKind::InstallDependencies,
            verification_step: "verify:deps:node".into(),
            ..unknown_action.clone()
        };
        assert!(!verify_action_default(&node_action, &empty_runner, &dir, "arch").verified);
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        assert!(verify_action_default(&node_action, &empty_runner, &dir, "arch").verified);

        // Python deps: missing .venv -> false, present -> true
        let py_action = PlanAction {
            kind: ActionKind::InstallDependencies,
            verification_step: "verify:deps:python".into(),
            ..unknown_action.clone()
        };
        assert!(!verify_action_default(&py_action, &empty_runner, &dir, "arch").verified);
        std::fs::create_dir_all(dir.join(".venv")).unwrap();
        assert!(verify_action_default(&py_action, &empty_runner, &dir, "arch").verified);

        // Rust deps: missing Cargo.lock -> false; Cargo.lock + Cargo.toml -> depends on cargo metadata
        let rust_action = PlanAction {
            kind: ActionKind::SyncLockfile,
            verification_step: "verify:deps:rust".into(),
            ..unknown_action.clone()
        };
        assert!(!verify_action_default(&rust_action, &empty_runner, &dir, "arch").verified);
        std::fs::write(dir.join("Cargo.lock"), "version = 3\n").unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n").unwrap();
        assert!(!verify_action_default(&rust_action, &empty_runner, &dir, "arch").verified);

        let mut rust_runner = MockRunner::new();
        rust_runner.set("cargo", true, "{}");
        assert!(verify_action_default(&rust_action, &rust_runner, &dir, "arch").verified);

        // System package & service verification
        let mut runner = MockRunner::new();
        runner.set("pacman", true, "git 2.48.0");
        runner.set("systemctl", true, "active\n");

        let pkg_action = PlanAction {
            kind: ActionKind::InstallSystemPackage,
            target: "git".into(),
            verification_step: "verify:system:git".into(),
            ..unknown_action.clone()
        };
        assert!(verify_action_default(&pkg_action, &runner, &dir, "arch").verified);
        assert!(!verify_action_default(&pkg_action, &empty_runner, &dir, "arch").verified);

        let svc_action = PlanAction {
            kind: ActionKind::StartService,
            target: "postgresql".into(),
            verification_step: "verify:service:postgresql".into(),
            ..unknown_action
        };
        assert!(verify_action_default(&svc_action, &runner, &dir, "arch").verified);
        assert!(!verify_action_default(&svc_action, &empty_runner, &dir, "arch").verified);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compensation_respects_independent_risk_level() {
        let h = host();
        let dir = PathBuf::from("/tmp/nonexistent-comp-risk-test");

        // Forward action is SystemPrivileged, compensating action is ProjectWrite.
        // Without approve_system, forward fails? No, forward needs approve_system to run,
        // so test: forward is SystemPrivileged (approved), compensation is ProjectWrite -> runs via runner, NOT escalator.
        // And test: forward is ProjectWrite (approved), compensation is SystemPrivileged -> blocked without approve_system!
        let plan_priv_comp = EnvironmentPlan {
            plan_id: "p-comp-1".into(),
            project_root: dir.clone(),
            host_fingerprint: compute_host_fingerprint(&h),
            manifest_hash: compute_manifest_hash(&dir),
            actions: vec![PlanAction {
                id: "a1".into(),
                depends_on: vec![],
                kind: ActionKind::InstallDependencies,
                target: "npm".into(),
                command: vec!["npm".into(), "ci".into()],
                reason: "drift".into(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: Some(CompensatingAction {
                    description: "privileged undo".into(),
                    command: vec!["systemctl".into(), "restart".into(), "foo".into()],
                    requires_separate_authorization: true,
                    risk_level: RiskLevel::SystemPrivileged,
                    executes_scripts: false,
                }),
                verification_step: "verify:deps:node".into(),
            }],
        };

        let mut fail_runner = MockRunner::new();
        fail_runner.set("npm", false, "");
        fail_runner.set("systemctl", true, "");

        let policy_no_sys = ConsentPolicy {
            approve_project_writes: true,
            approve_compensation: true,
            approve_system: false,
            ..Default::default()
        };
        let rep = execute_plan(
            &plan_priv_comp,
            &h,
            &dir,
            &policy_no_sys,
            &fail_runner,
            &MockEscalator(true),
        );
        // Must NOT compensate because comp.risk_level is SystemPrivileged and approve_system is false
        assert_eq!(rep.records[0].outcome, ActionOutcome::Failed);

        let policy_with_sys = ConsentPolicy {
            approve_system: true,
            ..policy_no_sys
        };
        let rep_ok = execute_plan(
            &plan_priv_comp,
            &h,
            &dir,
            &policy_with_sys,
            &fail_runner,
            &MockEscalator(true),
        );
        assert_eq!(rep_ok.records[0].outcome, ActionOutcome::Compensated);

        // Now ProjectWrite compensation should succeed WITHOUT approve_system, via runner (even if escalator denies)
        let plan_proj_comp = EnvironmentPlan {
            plan_id: "p-comp-2".into(),
            project_root: dir.clone(),
            host_fingerprint: compute_host_fingerprint(&h),
            manifest_hash: compute_manifest_hash(&dir),
            actions: vec![PlanAction {
                id: "a2".into(),
                depends_on: vec![],
                kind: ActionKind::InstallDependencies,
                target: "npm".into(),
                command: vec!["npm".into(), "ci".into()],
                reason: "drift".into(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: Some(CompensatingAction {
                    description: "project undo".into(),
                    command: vec!["cleanup".into()],
                    requires_separate_authorization: false,
                    risk_level: RiskLevel::ProjectWrite,
                    executes_scripts: false,
                }),
                verification_step: "verify:deps:node".into(),
            }],
        };
        let mut runner2 = MockRunner::new();
        runner2.set("npm", false, "");
        runner2.set("cleanup", true, "ok");
        let policy_proj = ConsentPolicy {
            approve_project_writes: true,
            approve_compensation: true,
            approve_system: false,
            ..Default::default()
        };
        let rep_proj = execute_plan(
            &plan_proj_comp,
            &h,
            &dir,
            &policy_proj,
            &runner2,
            &MockEscalator(false),
        );
        assert_eq!(rep_proj.records[0].outcome, ActionOutcome::Compensated);
    }
}
