use crate::model::{
    ActionKind, CompensatingAction, Discrepancy, DiscrepancyKind, EnvironmentPlan, HostProfile,
    PlanAction, ProjectProfile, RiskLevel, RuntimeCheck,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

pub fn compute_host_fingerprint(host: &HostProfile) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.os.distro_family.as_bytes());
    hasher.update(b"|");
    hasher.update(host.os.arch.as_bytes());
    hasher.update(b"|");
    for (cmd, rt) in &host.runtimes {
        hasher.update(cmd.as_bytes());
        hasher.update(b"=");
        if let Some(ver) = &rt.raw_version_output {
            hasher.update(ver.as_bytes());
        }
        hasher.update(b";");
    }
    for (pkg, status) in &host.system_packages {
        hasher.update(pkg.as_bytes());
        hasher.update(format!("{status:?}").as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

pub fn compute_manifest_hash(project_dir: &Path) -> String {
    let files = [
        "forge.toml",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        ".nvmrc",
        ".node-version",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rust-toolchain",
        "pyproject.toml",
        "requirements.txt",
        ".python-version",
        "uv.lock",
        "poetry.lock",
        "Dockerfile",
        "compose.yaml",
    ];
    let mut hasher = Sha256::new();
    for rel in files {
        let p = project_dir.join(rel);
        if p.is_file()
            && let Ok(bytes) = fs::read(&p)
        {
            hasher.update(rel.as_bytes());
            hasher.update(b":");
            hasher.update(&bytes);
            hasher.update(b"\n");
        }
    }
    format!("{:x}", hasher.finalize())
}

pub fn topological_sort_actions(actions: Vec<PlanAction>) -> Result<Vec<PlanAction>, String> {
    let mut by_id: BTreeMap<String, PlanAction> = BTreeMap::new();
    for a in actions {
        if by_id.contains_key(&a.id) {
            return Err(format!("Duplicate action id: {}", a.id));
        }
        by_id.insert(a.id.clone(), a);
    }

    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (id, action) in &by_id {
        let mut deg = 0usize;
        for dep in &action.depends_on {
            if by_id.contains_key(dep) {
                deg += 1;
                dependents.entry(dep.clone()).or_default().push(id.clone());
            }
        }
        in_degree.insert(id.clone(), deg);
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
        .collect();

    let mut ordered = Vec::with_capacity(by_id.len());
    while let Some(id) = queue.pop_front() {
        if let Some(action) = by_id.remove(&id) {
            ordered.push(action);
        }
        if let Some(deps) = dependents.get(&id) {
            for next in deps {
                if let Some(d) = in_degree.get_mut(next) {
                    *d -= 1;
                    if *d == 0 {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }

    if !by_id.is_empty() {
        return Err("Cycle detected in EnvironmentPlan action graph".to_string());
    }

    Ok(ordered)
}

pub fn build_environment_plan(
    project: &ProjectProfile,
    host: &HostProfile,
    runtime_checks: &[RuntimeCheck],
    discrepancies: &[Discrepancy],
) -> Result<EnvironmentPlan, String> {
    let mut actions: Vec<PlanAction> = Vec::new();
    let mut added_ids: BTreeSet<String> = BTreeSet::new();

    let host_fingerprint = compute_host_fingerprint(host);
    let manifest_hash = compute_manifest_hash(&project.root);

    // 1. Runtime actions
    let mut runtime_action_ids: BTreeMap<&str, String> = BTreeMap::new();
    for rt in runtime_checks {
        if matches!(rt.status.as_str(), "MISSING" | "MISMATCH") {
            let (id, cmd) = match rt.name.as_str() {
                "Node.js" => (
                    "install-runtime:node".to_string(),
                    vec!["fnm".into(), "install".into(), rt.required.clone()],
                ),
                "Rust" => (
                    "install-runtime:rust".to_string(),
                    vec![
                        "rustup".into(),
                        "toolchain".into(),
                        "install".into(),
                        rt.required.clone(),
                    ],
                ),
                "Python" => (
                    "install-runtime:python".to_string(),
                    vec!["uv".into(), "python".into(), "install".into(), rt.required.clone()],
                ),
                _ => continue,
            };

            if added_ids.insert(id.clone()) {
                let key = match rt.name.as_str() {
                    "Node.js" => "node",
                    "Rust" => "rust",
                    "Python" => "python",
                    _ => "",
                };
                runtime_action_ids.insert(key, id.clone());
                actions.push(PlanAction {
                    id,
                    depends_on: Vec::new(),
                    kind: ActionKind::InstallRuntime,
                    target: format!("{} {}", rt.name, rt.required),
                    command: cmd,
                    reason: format!(
                        "{} status is {} (required: {})",
                        rt.name, rt.status, rt.required
                    ),
                    risk_level: RiskLevel::UserEnvWrite,
                    executes_scripts: false,
                    compensating_action: None,
                    verification_step: format!("verify:runtime:{}", key),
                });
            }
        }
    }

    // 2. System package actions
    for d in discrepancies {
        if let Some(pkg) = d.requirement_id.strip_prefix("system:")
            && d.kind == DiscrepancyKind::Missing
        {
            let id = format!("install-system:{pkg}");
            if added_ids.insert(id.clone()) {
                let (install_cmd, remove_cmd) = match host.os.distro_family.as_str() {
                    "debian" => (
                        vec!["apt-get".into(), "install".into(), "-y".into(), pkg.into()],
                        vec!["apt-get".into(), "remove".into(), "-y".into(), pkg.into()],
                    ),
                    "arch" => (
                        vec!["pacman".into(), "-S".into(), "--noconfirm".into(), pkg.into()],
                        vec!["pacman".into(), "-R".into(), "--noconfirm".into(), pkg.into()],
                    ),
                    "fedora" => (
                        vec!["dnf".into(), "install".into(), "-y".into(), pkg.into()],
                        vec!["dnf".into(), "remove".into(), "-y".into(), pkg.into()],
                    ),
                    _ => (
                        vec!["echo".into(), format!("install {pkg}")],
                        vec!["echo".into(), format!("remove {pkg}")],
                    ),
                };

                actions.push(PlanAction {
                    id,
                    depends_on: Vec::new(),
                    kind: ActionKind::InstallSystemPackage,
                    target: pkg.to_string(),
                    command: install_cmd,
                    reason: d.message.clone(),
                    risk_level: RiskLevel::SystemPrivileged,
                    executes_scripts: false,
                    compensating_action: Some(CompensatingAction {
                        description: format!("Remove system package {pkg} (requires separate authorization)"),
                        command: remove_cmd,
                        requires_separate_authorization: true,
                    }),
                    verification_step: format!("verify:system:{pkg}"),
                });
            }
        }
    }

    // 3. Service actions
    for d in discrepancies {
        if let Some(svc) = d.requirement_id.strip_prefix("service:")
            && d.kind == DiscrepancyKind::Missing
        {
            let id = format!("start-service:{svc}");
            if added_ids.insert(id.clone()) {
                let mut deps = Vec::new();
                let pkg_id = format!("install-system:{svc}");
                if added_ids.contains(&pkg_id) {
                    deps.push(pkg_id);
                }
                actions.push(PlanAction {
                    id,
                    depends_on: deps,
                    kind: ActionKind::StartService,
                    target: svc.to_string(),
                    command: vec!["systemctl".into(), "start".into(), svc.into()],
                    reason: d.message.clone(),
                    risk_level: RiskLevel::SystemPrivileged,
                    executes_scripts: false,
                    compensating_action: Some(CompensatingAction {
                        description: format!("Stop service {svc} (requires separate authorization)"),
                        command: vec!["systemctl".into(), "stop".into(), svc.into()],
                        requires_separate_authorization: true,
                    }),
                    verification_step: format!("verify:service:{svc}"),
                });
            }
        }
    }

    // 4. Node dependency sync
    let has_node_dep_issue = discrepancies.iter().any(|d| {
        d.requirement_id.starts_with("npm:")
            && matches!(
                d.kind,
                DiscrepancyKind::InstalledDrift | DiscrepancyKind::LockfileDrift
            )
    });
    if has_node_dep_issue && let Some(node) = &project.node {
        let id = "install-deps:node".to_string();
        if added_ids.insert(id.clone()) {
            let mut deps = Vec::new();
            if let Some(rt_id) = runtime_action_ids.get("node") {
                deps.push(rt_id.clone());
            }
            let cmd = match node.package_manager.as_str() {
                "pnpm" => vec!["pnpm".into(), "install".into(), "--frozen-lockfile".into(), "--ignore-scripts".into()],
                "yarn" => vec!["yarn".into(), "install".into(), "--immutable".into()],
                _ => vec!["npm".into(), "ci".into(), "--ignore-scripts".into()],
            };
            actions.push(PlanAction {
                id,
                depends_on: deps,
                kind: ActionKind::InstallDependencies,
                target: format!("{} dependencies", node.package_manager),
                command: cmd,
                reason: "Node dependencies or lockfile state drifted from manifest".to_string(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: Some(CompensatingAction {
                    description: "Partial node_modules state can be re-synced from lockfile".to_string(),
                    command: vec!["npm".into(), "ci".into(), "--ignore-scripts".into()],
                    requires_separate_authorization: false,
                }),
                verification_step: "verify:deps:node".to_string(),
            });
        }
    }

    // 5. Python venv/deps
    let has_py_venv_issue = discrepancies
        .iter()
        .any(|d| d.requirement_id == "python:venv");
    if has_py_venv_issue {
        let id = "install-deps:python".to_string();
        if added_ids.insert(id.clone()) {
            let mut deps = Vec::new();
            if let Some(rt_id) = runtime_action_ids.get("python") {
                deps.push(rt_id.clone());
            }
            actions.push(PlanAction {
                id,
                depends_on: deps,
                kind: ActionKind::InstallDependencies,
                target: "Python .venv".to_string(),
                command: vec!["python3".into(), "-m".into(), "venv".into(), ".venv".into()],
                reason: "Python dependencies declared without a local .venv".to_string(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: None,
                verification_step: "verify:deps:python".to_string(),
            });
        }
    }

    // 6. Rust Cargo.lock sync
    let has_rust_lock_issue = discrepancies
        .iter()
        .any(|d| d.requirement_id == "rust:lockfile" || d.requirement_id.starts_with("cargo:"));
    if has_rust_lock_issue {
        let id = "sync-lockfile:rust".to_string();
        if added_ids.insert(id.clone()) {
            let mut deps = Vec::new();
            if let Some(rt_id) = runtime_action_ids.get("rust") {
                deps.push(rt_id.clone());
            }
            actions.push(PlanAction {
                id,
                depends_on: deps,
                kind: ActionKind::SyncLockfile,
                target: "Cargo.lock".to_string(),
                command: vec!["cargo".into(), "generate-lockfile".into()],
                reason: "Cargo.lock is missing or out of sync with Cargo.toml".to_string(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: None,
                verification_step: "verify:deps:rust".to_string(),
            });
        }
    }

    let ordered = topological_sort_actions(actions)?;
    let plan_id = format!("plan-{}", &manifest_hash[..12.min(manifest_hash.len())]);

    Ok(EnvironmentPlan {
        plan_id,
        project_root: project.root.clone(),
        host_fingerprint,
        manifest_hash,
        actions: ordered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Ecosystem, NodeLockfileReport, NodeProjectInspection, OsInfo};
    use std::path::PathBuf;

    fn sample_host() -> HostProfile {
        HostProfile {
            os: OsInfo {
                id: Some("ubuntu".into()),
                name: Some("Ubuntu".into()),
                version_id: Some("24.04".into()),
                id_like: vec!["debian".into()],
                distro_family: "debian".into(),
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

    fn sample_project() -> ProjectProfile {
        ProjectProfile {
            name: "demo".into(),
            root: PathBuf::from("/tmp/nonexistent-forge-planner-test"),
            config_path: PathBuf::from("/tmp/nonexistent-forge-planner-test/forge.toml"),
            ecosystems: vec![Ecosystem::Node],
            requirements: vec![],
            node: Some(NodeProjectInspection {
                engines_node: Some("22".into()),
                nvmrc: None,
                package_manager: "npm".into(),
                secondary_lockfile: None,
                scripts: BTreeMap::new(),
                node_modules_found: false,
                dependencies: vec![],
                dev_dependencies: vec![],
                lockfile: NodeLockfileReport {
                    status: "FOUND".into(),
                    version: Some(3),
                    error: None,
                    root_validation: None,
                    locked_dependencies: vec![],
                    locked_dev_dependencies: vec![],
                },
            }),
            rust: None,
            python: None,
            system: None,
        }
    }

    #[test]
    fn minimal_change_emits_no_actions_when_healthy() {
        let plan = build_environment_plan(&sample_project(), &sample_host(), &[], &[]).unwrap();
        assert!(plan.actions.is_empty());
    }

    #[test]
    fn orders_runtime_before_dependencies() {
        let rt_checks = vec![RuntimeCheck {
            name: "Node.js".into(),
            required: "22".into(),
            detected: None,
            status: "MISSING".into(),
            binary_path: None,
            manager: None,
            shadowed: false,
        }];
        let discs = vec![Discrepancy {
            requirement_id: "npm:react".into(),
            severity: crate::model::Severity::Warning,
            kind: DiscrepancyKind::InstalledDrift,
            message: "not installed".into(),
            evidence: vec![],
        }];

        let plan =
            build_environment_plan(&sample_project(), &sample_host(), &rt_checks, &discs).unwrap();
        assert_eq!(plan.actions.len(), 2);
        assert_eq!(plan.actions[0].id, "install-runtime:node");
        assert_eq!(plan.actions[1].id, "install-deps:node");
        assert_eq!(
            plan.actions[1].depends_on,
            vec!["install-runtime:node".to_string()]
        );
        assert!(!plan.actions[1].executes_scripts);
        assert_eq!(plan.actions[1].command, vec!["npm", "ci", "--ignore-scripts"]);
    }

    #[test]
    fn rejects_cyclic_action_graph() {
        let a = PlanAction {
            id: "a".into(),
            depends_on: vec!["b".into()],
            kind: ActionKind::WriteConfig,
            target: "a".into(),
            command: vec![],
            reason: "".into(),
            risk_level: RiskLevel::ProjectWrite,
            executes_scripts: false,
            compensating_action: None,
            verification_step: "".into(),
        };
        let b = PlanAction {
            id: "b".into(),
            depends_on: vec!["a".into()],
            ..a.clone()
        };
        assert!(topological_sort_actions(vec![a, b]).is_err());
    }
}
