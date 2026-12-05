use crate::host::{CommandOutput, CommandRunner};
use crate::model::{
    ActionExecutionRecord, ActionOutcome, EnvironmentPlan, ExecutionReport, HostProfile,
    PlanAction, RiskLevel, VerificationRecord,
};
use crate::planner::{compute_host_fingerprint, compute_manifest_hash};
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
}

pub fn verify_action_default(action: &PlanAction, runner: &dyn CommandRunner) -> VerificationRecord {
    if let Some(target) = action.verification_step.strip_prefix("verify:runtime:") {
        let cmd = match target {
            "node" => "node",
            "python" => "python3",
            "rust" => "rustc",
            _ => target,
        };
        return match runner.run(cmd, &["--version"]) {
            Some(out) if out.success => VerificationRecord {
                verified: true,
                detail: format!("{cmd} verified: {}", out.stdout.trim()),
            },
            _ => VerificationRecord {
                verified: false,
                detail: format!("{cmd} --version check failed after action"),
            },
        };
    }

    VerificationRecord {
        verified: true,
        detail: format!("Command completed for {}", action.target),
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

    if current_host_fp != plan.host_fingerprint || current_manifest_hash != plan.manifest_hash {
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
                let verification = verify_action_default(action, runner);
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
                if policy.approve_compensation
                    && let Some(comp) = &action.compensating_action
                    && (!comp.requires_separate_authorization || policy.approve_system)
                    && let Some((cp, cargs)) = comp.command.split_first()
                {
                    let c_refs: Vec<&str> = cargs.iter().map(String::as_str).collect();
                    let comp_out = if action.risk_level == RiskLevel::SystemPrivileged {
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
}
