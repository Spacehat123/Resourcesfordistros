use crate::host::is_valid_system_identifier;
use crate::model::{
    ActionKind, CompensatingAction, Discrepancy, DiscrepancyKind, EnvironmentPlan, HostProfile,
    PlanAction, ProjectProfile, RiskLevel, RuntimeCheck,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

pub fn compute_host_fingerprint(host: &HostProfile) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.os.distro_family.as_bytes());
    hasher.update(b"|");
    hasher.update(host.os.arch.as_bytes());
    hasher.update(b"|");
    for p in &host.path_entries {
        hasher.update(p.to_string_lossy().as_bytes());
        hasher.update(b":");
    }
    hasher.update(b"|");
    for (cmd, rt) in &host.runtimes {
        hasher.update(cmd.as_bytes());
        hasher.update(b"=");
        if let Some(ver) = &rt.raw_version_output {
            hasher.update(ver.as_bytes());
        }
        hasher.update(b";");
    }
    hasher.update(b"|");
    for (pkg, status) in &host.system_packages {
        hasher.update(pkg.as_bytes());
        hasher.update(format!("{status:?}").as_bytes());
        hasher.update(b";");
    }
    hasher.update(b"|");
    for (svc, status) in &host.services {
        hasher.update(svc.as_bytes());
        hasher.update(format!("{status:?}").as_bytes());
        hasher.update(b";");
    }
    hasher.update(b"|");
    for (tool, info) in &host.build_tools {
        hasher.update(tool.as_bytes());
        hasher.update(b"=");
        if let Some(path) = &info.resolved_path {
            hasher.update(path.to_string_lossy().as_bytes());
        }
        hasher.update(b";");
    }
    format!("{:x}", hasher.finalize())
}

pub fn map_build_tool_to_package(tool: &str, distro_family: &str) -> Option<&'static str> {
    match (tool, distro_family) {
        ("cc", "debian") => Some("build-essential"),
        ("cc", "fedora" | "arch") => Some("gcc"),
        ("pkg-config", "debian" | "fedora") => Some("pkg-config"),
        ("pkg-config", "arch") => Some("pkgconf"),
        ("make", "debian" | "fedora" | "arch") => Some("make"),
        _ => None,
    }
}

fn extract_node_workspace_patterns(bytes: &[u8]) -> Vec<String> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Vec::new();
    };
    let Some(ws) = val.get("workspaces") else {
        return Vec::new();
    };
    let arr = if let Some(a) = ws.as_array() {
        Some(a)
    } else {
        ws.get("packages").and_then(|p| p.as_array())
    };
    arr.map(|items| {
        items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    })
    .unwrap_or_default()
}

fn extract_cargo_workspace_patterns(bytes: &[u8]) -> Vec<String> {
    let Ok(raw) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let Ok(val) = toml::from_str::<toml::Value>(raw) else {
        return Vec::new();
    };
    val.get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn glob_segment_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !rest.starts_with(part) {
                return false;
            }
            rest = &rest[part.len()..];
        } else if idx == parts.len() - 1 && !pattern.ends_with('*') {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

fn glob_path_match(pattern_segs: &[&str], path_segs: &[&str]) -> bool {
    match (pattern_segs.first(), path_segs.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            glob_path_match(&pattern_segs[1..], path_segs)
                || (!path_segs.is_empty() && glob_path_match(pattern_segs, &path_segs[1..]))
        }
        (Some(p), Some(s)) => glob_segment_match(p, s) && glob_path_match(&pattern_segs[1..], &path_segs[1..]),
        _ => false,
    }
}

fn collect_dirs_bounded(
    base: &Path,
    current: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(name, "node_modules" | "target" | ".git") {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(base) {
            out.push(rel.to_path_buf());
        }
        if depth < max_depth {
            collect_dirs_bounded(base, &path, depth + 1, max_depth, out);
        }
    }
}

fn resolve_workspace_manifests(
    project_dir: &Path,
    patterns: &[String],
    manifest_name: &str,
) -> BTreeSet<PathBuf> {
    let mut results = BTreeSet::new();
    let mut candidate_dirs: Option<Vec<PathBuf>> = None;

    for raw_pat in patterns {
        let pat = raw_pat
            .trim()
            .trim_start_matches("./")
            .trim_end_matches('/');
        if pat.is_empty() || pat.starts_with('/') || pat.starts_with('!') || pat.contains("..") {
            continue;
        }
        if !pat.contains('*') {
            let rel = PathBuf::from(pat).join(manifest_name);
            if project_dir.join(&rel).is_file() {
                results.insert(rel);
            }
            continue;
        }

        let dirs = candidate_dirs.get_or_insert_with(|| {
            let mut d = Vec::new();
            collect_dirs_bounded(project_dir, project_dir, 1, 4, &mut d);
            d
        });

        let pat_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        for rel_dir in dirs.iter() {
            let rel_str = rel_dir.to_string_lossy();
            let dir_segs: Vec<&str> = rel_str.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
            if glob_path_match(&pat_segs, &dir_segs) {
                let rel_manifest = rel_dir.join(manifest_name);
                if project_dir.join(&rel_manifest).is_file() {
                    results.insert(rel_manifest);
                }
            }
        }
    }

    results
}

pub fn compute_manifest_hash(project_dir: &Path) -> String {
    let files = [
        "forge.toml",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        ".yarnrc.yml",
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
    let mut node_ws_patterns = Vec::new();
    let mut cargo_ws_patterns = Vec::new();

    for rel in files {
        let p = project_dir.join(rel);
        if p.is_file()
            && let Ok(bytes) = fs::read(&p)
        {
            if rel == "package.json" {
                node_ws_patterns = extract_node_workspace_patterns(&bytes);
            } else if rel == "Cargo.toml" {
                cargo_ws_patterns = extract_cargo_workspace_patterns(&bytes);
            }
            hasher.update(rel.as_bytes());
            hasher.update(b":");
            hasher.update(&bytes);
            hasher.update(b"\n");
        }
    }

    for rel in resolve_workspace_manifests(project_dir, &node_ws_patterns, "package.json") {
        let p = project_dir.join(&rel);
        if let Ok(bytes) = fs::read(&p) {
            hasher.update(rel.to_string_lossy().as_bytes());
            hasher.update(b":");
            hasher.update(&bytes);
            hasher.update(b"\n");
        }
    }

    for rel in resolve_workspace_manifests(project_dir, &cargo_ws_patterns, "Cargo.toml") {
        let p = project_dir.join(&rel);
        if let Ok(bytes) = fs::read(&p) {
            hasher.update(rel.to_string_lossy().as_bytes());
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
        let mut seen_deps: BTreeSet<&str> = BTreeSet::new();
        for dep in &action.depends_on {
            if dep == id {
                return Err(format!("Self-dependency detected on action '{id}'"));
            }
            if !seen_deps.insert(dep.as_str()) {
                return Err(format!("Duplicate dependency '{dep}' in action '{id}'"));
            }
            if !by_id.contains_key(dep) {
                return Err(format!(
                    "Unknown dependency '{dep}' referenced by action '{id}'"
                ));
            }
            deg += 1;
            dependents.entry(dep.clone()).or_default().push(id.clone());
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

pub fn validate_plan_integrity(plan: &EnvironmentPlan, project_dir: &Path) -> Result<(), String> {
    let plan_root =
        fs::canonicalize(&plan.project_root).unwrap_or_else(|_| plan.project_root.clone());
    let exec_root = fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    if plan_root != exec_root {
        return Err(format!(
            "Plan project_root '{}' does not match target project_dir '{}'",
            plan_root.display(),
            exec_root.display()
        ));
    }

    topological_sort_actions(plan.actions.clone())?;

    let mut seen_ids = BTreeSet::new();
    for action in &plan.actions {
        for dep in &action.depends_on {
            if !seen_ids.contains(dep.as_str()) {
                return Err(format!(
                    "Action '{}' appears before its dependency '{}'",
                    action.id, dep
                ));
            }
        }
        if action.command.is_empty() || action.command[0].trim().is_empty() {
            return Err(format!("Action '{}' has an empty command", action.id));
        }
        if let Some(comp) = &action.compensating_action
            && (comp.command.is_empty() || comp.command[0].trim().is_empty())
        {
            return Err(format!(
                "Action '{}' has a compensating_action with an empty command",
                action.id
            ));
        }
        if matches!(
            action.kind,
            ActionKind::InstallSystemPackage | ActionKind::StartService
        ) && !is_valid_system_identifier(&action.target)
        {
            return Err(format!(
                "Action '{}' has invalid system identifier '{}'",
                action.id, action.target
            ));
        }
        seen_ids.insert(action.id.as_str());
    }

    Ok(())
}

fn detect_yarn_major_version(host: &HostProfile, project_dir: &Path) -> Option<u32> {
    if project_dir.join(".yarnrc.yml").is_file() {
        return Some(2);
    }
    let rt = host.runtimes.get("yarn")?;
    let ver_str = rt
        .active
        .as_ref()
        .and_then(|a| a.version.as_deref())
        .or(rt.raw_version_output.as_deref())?;
    let start = ver_str.find(|c: char| c.is_ascii_digit())?;
    let major_str: String = ver_str[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    major_str.parse::<u32>().ok()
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
            if !is_valid_system_identifier(pkg) {
                return Err(format!("Invalid system package identifier: '{pkg}'"));
            }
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
                        risk_level: RiskLevel::SystemPrivileged,
                        executes_scripts: false,
                    }),
                    verification_step: format!("verify:system:{pkg}"),
                });
            }
        }
    }

    // 2b. Host build prerequisite actions (mapped per distro)
    let mut build_tool_pkg_ids: Vec<String> = Vec::new();
    for d in discrepancies {
        if let Some(tool) = d.requirement_id.strip_prefix("build-tool:")
            && d.kind == DiscrepancyKind::Missing
            && let Some(pkg) = map_build_tool_to_package(tool, &host.os.distro_family)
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
                    _ => unreachable!("map_build_tool_to_package only maps debian, arch, fedora"),
                };

                actions.push(PlanAction {
                    id: id.clone(),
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
                        risk_level: RiskLevel::SystemPrivileged,
                        executes_scripts: false,
                    }),
                    verification_step: format!("verify:system:{pkg}"),
                });
            }
            build_tool_pkg_ids.push(id);
        }
    }

    // 3. Service actions
    for d in discrepancies {
        if let Some(svc) = d.requirement_id.strip_prefix("service:")
            && d.kind == DiscrepancyKind::Missing
        {
            if !is_valid_system_identifier(svc) {
                return Err(format!("Invalid system service identifier: '{svc}'"));
            }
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
                        risk_level: RiskLevel::SystemPrivileged,
                        executes_scripts: false,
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
            let (cmd, risk_level, executes_scripts) = match node.package_manager.as_str() {
                "pnpm" => (
                    vec![
                        "pnpm".into(),
                        "install".into(),
                        "--frozen-lockfile".into(),
                        "--ignore-scripts".into(),
                    ],
                    RiskLevel::ProjectWrite,
                    false,
                ),
                "yarn" => {
                    if detect_yarn_major_version(host, &project.root) == Some(1) {
                        (
                            vec![
                                "yarn".into(),
                                "install".into(),
                                "--frozen-lockfile".into(),
                                "--ignore-scripts".into(),
                            ],
                            RiskLevel::ProjectWrite,
                            false,
                        )
                    } else {
                        (
                            vec!["yarn".into(), "install".into(), "--immutable".into()],
                            RiskLevel::UntrustedScriptExecution,
                            true,
                        )
                    }
                }
                _ => (
                    vec!["npm".into(), "ci".into(), "--ignore-scripts".into()],
                    RiskLevel::ProjectWrite,
                    false,
                ),
            };
            actions.push(PlanAction {
                id,
                depends_on: deps,
                kind: ActionKind::InstallDependencies,
                target: format!("{} dependencies", node.package_manager),
                command: cmd,
                reason: "Node dependencies or lockfile state drifted from manifest".to_string(),
                risk_level,
                executes_scripts,
                compensating_action: Some(CompensatingAction {
                    description: "Partial node_modules state can be re-synced from lockfile".to_string(),
                    command: vec!["npm".into(), "ci".into(), "--ignore-scripts".into()],
                    requires_separate_authorization: false,
                    risk_level: RiskLevel::ProjectWrite,
                    executes_scripts: false,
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
            for pkg_id in &build_tool_pkg_ids {
                if !deps.contains(pkg_id) {
                    deps.push(pkg_id.clone());
                }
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
    use crate::model::{Ecosystem, NodeLockfileReport, NodeProjectInspection, OsInfo, Severity};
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
            build_tools: BTreeMap::new(),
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

    fn make_action(id: &str, depends_on: Vec<&str>) -> PlanAction {
        PlanAction {
            id: id.into(),
            depends_on: depends_on.into_iter().map(str::to_string).collect(),
            kind: ActionKind::WriteConfig,
            target: id.into(),
            command: vec!["true".into()],
            reason: String::new(),
            risk_level: RiskLevel::ProjectWrite,
            executes_scripts: false,
            compensating_action: None,
            verification_step: String::new(),
        }
    }

    #[test]
    fn rejects_unknown_duplicate_and_self_dependencies() {
        let unknown = make_action("a", vec!["missing"]);
        assert!(topological_sort_actions(vec![unknown]).is_err());

        let a = make_action("a", vec![]);
        let dup = make_action("b", vec!["a", "a"]);
        assert!(topological_sort_actions(vec![a, dup]).is_err());

        let self_dep = make_action("a", vec!["a"]);
        assert!(topological_sort_actions(vec![self_dep]).is_err());
    }

    #[test]
    fn yarn_v1_vs_berry_and_unknown_script_classification() {
        use crate::model::{DetectedRuntime, RuntimeCandidate, RuntimeManager};

        let mut proj = sample_project();
        proj.node.as_mut().unwrap().package_manager = "yarn".into();
        let discs = vec![Discrepancy {
            requirement_id: "npm:react".into(),
            severity: crate::model::Severity::Warning,
            kind: DiscrepancyKind::InstalledDrift,
            message: "not installed".into(),
            evidence: vec![],
        }];

        // 1. Unknown yarn version -> UntrustedScriptExecution + executes_scripts: true
        let plan_unknown = build_environment_plan(&proj, &sample_host(), &[], &discs).unwrap();
        assert!(plan_unknown.actions[0].executes_scripts);
        assert_eq!(
            plan_unknown.actions[0].risk_level,
            RiskLevel::UntrustedScriptExecution
        );

        // 2. Yarn v1 -> --frozen-lockfile --ignore-scripts, executes_scripts: false
        let mut host_v1 = sample_host();
        host_v1.runtimes.insert(
            "yarn".into(),
            DetectedRuntime {
                name: "Yarn".into(),
                command: "yarn".into(),
                active: Some(RuntimeCandidate {
                    path: PathBuf::from("/usr/bin/yarn"),
                    resolved_path: None,
                    version: Some("1.22.19".into()),
                    manager: RuntimeManager::System,
                    is_shim: false,
                    active: true,
                }),
                candidates: vec![],
                shadowed: false,
                raw_version_output: Some("1.22.19".into()),
            },
        );
        let plan_v1 = build_environment_plan(&proj, &host_v1, &[], &discs).unwrap();
        assert!(!plan_v1.actions[0].executes_scripts);
        assert_eq!(plan_v1.actions[0].risk_level, RiskLevel::ProjectWrite);
        assert_eq!(
            plan_v1.actions[0].command,
            vec!["yarn", "install", "--frozen-lockfile", "--ignore-scripts"]
        );

        // 3. Yarn Berry (4.x) -> UntrustedScriptExecution + executes_scripts: true
        let mut host_berry = sample_host();
        host_berry.runtimes.insert(
            "yarn".into(),
            DetectedRuntime {
                name: "Yarn".into(),
                command: "yarn".into(),
                active: None,
                candidates: vec![],
                shadowed: false,
                raw_version_output: Some("4.1.0".into()),
            },
        );
        let plan_berry = build_environment_plan(&proj, &host_berry, &[], &discs).unwrap();
        assert!(plan_berry.actions[0].executes_scripts);
        assert_eq!(
            plan_berry.actions[0].risk_level,
            RiskLevel::UntrustedScriptExecution
        );
    }

    #[test]
    fn rejects_invalid_system_and_service_identifiers_in_plan() {
        for bad in ["--option", "pkg;rm", "foo/bar", "bad name", "", ".", ".."] {
            let pkg_disc = vec![Discrepancy {
                requirement_id: format!("system:{bad}"),
                severity: crate::model::Severity::Error,
                kind: DiscrepancyKind::Missing,
                message: "missing".into(),
                evidence: vec![],
            }];
            assert!(
                build_environment_plan(&sample_project(), &sample_host(), &[], &pkg_disc).is_err(),
                "expected system package '{bad}' to be rejected"
            );

            let svc_disc = vec![Discrepancy {
                requirement_id: format!("service:{bad}"),
                severity: crate::model::Severity::Error,
                kind: DiscrepancyKind::Missing,
                message: "inactive".into(),
                evidence: vec![],
            }];
            assert!(
                build_environment_plan(&sample_project(), &sample_host(), &[], &svc_disc).is_err(),
                "expected service '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn host_fingerprint_tracks_path_and_services() {
        use crate::model::ServiceStatus;

        let base = sample_host();
        let fp_base = compute_host_fingerprint(&base);

        let mut with_path = base.clone();
        with_path.path_entries.push(PathBuf::from("/usr/local/bin"));
        assert_ne!(fp_base, compute_host_fingerprint(&with_path));

        let mut with_svc = base;
        with_svc
            .services
            .insert("postgresql".into(), ServiceStatus::Active);
        assert_ne!(fp_base, compute_host_fingerprint(&with_svc));
    }

    #[test]
    fn manifest_hash_tracks_workspace_members() {
        let dir = std::env::temp_dir().join(format!("forge-ws-hash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("packages/web")).unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"name":"root","workspaces":["./packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("packages/web/package.json"),
            r#"{"name":"web","version":"1.0.0"}"#,
        )
        .unwrap();

        let h1 = compute_manifest_hash(&dir);
        fs::write(
            dir.join("packages/web/package.json"),
            r#"{"name":"web","version":"2.0.0"}"#,
        )
        .unwrap();
        let h2 = compute_manifest_hash(&dir);
        assert_ne!(h1, h2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_plan_integrity_rejects_empty_commands() {
        let dir = PathBuf::from("/tmp/nonexistent-plan-integrity");
        let plan = EnvironmentPlan {
            plan_id: "p1".into(),
            project_root: dir.clone(),
            host_fingerprint: "h".into(),
            manifest_hash: "m".into(),
            actions: vec![PlanAction {
                id: "a1".into(),
                depends_on: vec![],
                kind: ActionKind::InstallDependencies,
                target: "node".into(),
                command: vec![],
                reason: "test".into(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: None,
                verification_step: "verify:deps:node".into(),
            }],
        };
        assert!(validate_plan_integrity(&plan, &dir).is_err());

        let plan_bad_comp = EnvironmentPlan {
            plan_id: "p2".into(),
            project_root: dir.clone(),
            host_fingerprint: "h".into(),
            manifest_hash: "m".into(),
            actions: vec![PlanAction {
                id: "a1".into(),
                depends_on: vec![],
                kind: ActionKind::InstallDependencies,
                target: "node".into(),
                command: vec!["npm".into(), "ci".into()],
                reason: "test".into(),
                risk_level: RiskLevel::ProjectWrite,
                executes_scripts: false,
                compensating_action: Some(CompensatingAction {
                    description: "bad comp".into(),
                    command: vec![],
                    requires_separate_authorization: false,
                    risk_level: RiskLevel::ProjectWrite,
                    executes_scripts: false,
                }),
                verification_step: "verify:deps:node".into(),
            }],
        };
        assert!(validate_plan_integrity(&plan_bad_comp, &dir).is_err());
    }

    #[test]
    fn maps_build_tool_cc_per_distro_and_orders_before_rust_sync() {
        assert_eq!(
            map_build_tool_to_package("cc", "debian"),
            Some("build-essential")
        );
        assert_eq!(map_build_tool_to_package("cc", "fedora"), Some("gcc"));
        assert_eq!(map_build_tool_to_package("cc", "arch"), Some("gcc"));
        assert_eq!(map_build_tool_to_package("cc", "alpine"), None);

        let project = sample_project();
        let mut host = sample_host();
        host.os.distro_family = "debian".to_string();

        let discrepancies = vec![
            Discrepancy {
                requirement_id: "build-tool:cc".to_string(),
                severity: Severity::Error,
                kind: DiscrepancyKind::Missing,
                message: "cc missing".to_string(),
                evidence: vec![],
            },
            Discrepancy {
                requirement_id: "rust:lockfile".to_string(),
                severity: Severity::Warning,
                kind: DiscrepancyKind::Missing,
                message: "Cargo.lock missing".to_string(),
                evidence: vec![],
            },
        ];

        let plan = build_environment_plan(&project, &host, &[], &discrepancies).unwrap();
        let ids: Vec<&str> = plan.actions.iter().map(|a| a.id.as_str()).collect();
        let pkg_pos = ids
            .iter()
            .position(|&id| id == "install-system:build-essential")
            .expect("should emit install-system:build-essential");
        let rust_pos = ids
            .iter()
            .position(|&id| id == "sync-lockfile:rust")
            .expect("should emit sync-lockfile:rust");
        assert!(pkg_pos < rust_pos);
        assert!(plan.actions[rust_pos]
            .depends_on
            .contains(&"install-system:build-essential".to_string()));
    }

    #[test]
    fn skips_build_tool_install_when_cc_is_present() {
        let project = sample_project();
        let mut host = sample_host();
        host.build_tools.insert(
            "cc".to_string(),
            crate::model::BuildToolInfo {
                command: "cc".to_string(),
                resolved_path: Some(PathBuf::from("/usr/bin/cc")),
                version: Some("cc 13.2.0".to_string()),
            },
        );

        let plan = build_environment_plan(&project, &host, &[], &[]).unwrap();
        assert!(!plan
            .actions
            .iter()
            .any(|a| a.kind == ActionKind::InstallSystemPackage));
    }

    #[test]
    fn host_fingerprint_changes_when_cc_availability_changes() {
        let mut host_missing = sample_host();
        host_missing.build_tools.insert(
            "cc".to_string(),
            crate::model::BuildToolInfo {
                command: "cc".to_string(),
                resolved_path: None,
                version: None,
            },
        );
        let fp_missing = compute_host_fingerprint(&host_missing);

        let mut host_present = sample_host();
        host_present.build_tools.insert(
            "cc".to_string(),
            crate::model::BuildToolInfo {
                command: "cc".to_string(),
                resolved_path: Some(PathBuf::from("/usr/bin/cc")),
                version: Some("cc 13.2.0".to_string()),
            },
        );
        let fp_present = compute_host_fingerprint(&host_present);

        assert_ne!(fp_missing, fp_present);
    }
}
