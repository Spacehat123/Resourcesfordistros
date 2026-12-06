use crate::adapters::node::{
    check_npm_requirement, inspect_node_project, read_package_json, PackageJson,
};
use crate::adapters::python::{
    check_python_compatibility, collect_python_requirements_and_discrepancies,
    inspect_python_project,
};
use crate::adapters::rust::{
    check_rust_compatibility, collect_rust_requirements_and_discrepancies, inspect_rust_project,
};
use crate::adapters::system::{
    collect_system_requirements_and_check_host, inspect_system_project,
};
use crate::host::{inspect_host, CommandRunner, HostProbe};
use crate::model::{
    Confidence, Discrepancy, DiscrepancyKind, Ecosystem, Evidence, ForgeConfig, InspectionReport,
    NodeProjectInspection, ProjectProfile, Requirement, RuntimeCheck, Severity,
};
use crate::planner::build_environment_plan;
use std::fs;
use std::path::Path;

pub fn extract_version(input: &str) -> Option<Vec<u32>> {
    let start = input.find(|c: char| c.is_ascii_digit())?;
    let version = &input[start..];

    let numeric_part: String = version
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();

    numeric_part
        .split('.')
        .map(|part| part.parse::<u32>().ok())
        .collect()
}

pub fn check_compatibility(
    runtime: &str,
    required: &str,
    detected: &str,
    runner: &dyn CommandRunner,
) -> &'static str {
    if runtime == "Rust" {
        return check_rust_compatibility(required, detected, runner);
    }

    if runtime == "Node.js" {
        return check_npm_requirement(required, detected);
    }

    if runtime == "Python" {
        return check_python_compatibility(required, detected);
    }

    let Some(required_version) = extract_version(required) else {
        return "UNVERIFIED";
    };

    let Some(detected_version) = extract_version(detected) else {
        return "UNVERIFIED";
    };

    if required_version.is_empty() || detected_version.is_empty() {
        return "UNVERIFIED";
    }

    let components_to_compare = required_version.len();

    if detected_version.len() < components_to_compare {
        return "UNVERIFIED";
    }

    if required_version
        .iter()
        .zip(detected_version.iter())
        .all(|(req, det)| req == det)
    {
        "COMPATIBLE"
    } else {
        "MISMATCH"
    }
}

fn collect_node_discrepancies(
    node: &NodeProjectInspection,
    discrepancies: &mut Vec<Discrepancy>,
) {
    if node.lockfile.status == "NOT_FOUND" {
        discrepancies.push(Discrepancy {
            requirement_id: "node:lockfile".to_string(),
            severity: Severity::Warning,
            kind: DiscrepancyKind::Missing,
            message: "package-lock.json not found".to_string(),
            evidence: vec![Evidence {
                source: "package-lock.json".to_string(),
                observed_value: None,
                confidence: Confidence::Verified,
            }],
        });
    } else if matches!(
        node.lockfile.status.as_str(),
        "MALFORMED" | "UNSUPPORTED" | "UNKNOWN_VERSION" | "INVALID_STRUCTURE"
    ) {
        discrepancies.push(Discrepancy {
            requirement_id: "node:lockfile".to_string(),
            severity: Severity::Error,
            kind: DiscrepancyKind::LockfileDrift,
            message: format!("package-lock.json status: {}", node.lockfile.status),
            evidence: vec![Evidence {
                source: "package-lock.json".to_string(),
                observed_value: node.lockfile.error.clone(),
                confidence: Confidence::Verified,
            }],
        });
    }

    if let Some(root) = &node.lockfile.root_validation {
        if root.status == "MISSING_ROOT_ENTRY" {
            discrepancies.push(Discrepancy {
                requirement_id: "node:lockfile:root".to_string(),
                severity: Severity::Error,
                kind: DiscrepancyKind::LockfileDrift,
                message: "Root package entry missing from package-lock.json".to_string(),
                evidence: vec![Evidence {
                    source: "package-lock.json#packages[\"\"]".to_string(),
                    observed_value: None,
                    confidence: Confidence::Verified,
                }],
            });
        } else {
            for issue in &root.issues {
                discrepancies.push(Discrepancy {
                    requirement_id: format!("npm:{}", issue.name),
                    severity: Severity::Error,
                    kind: DiscrepancyKind::LockfileDrift,
                    message: format!("{}: {} ({})", issue.group, issue.name, issue.kind),
                    evidence: vec![Evidence {
                        source: format!("package-lock.json#{}", issue.group),
                        observed_value: Some(issue.kind.clone()),
                        confidence: Confidence::Verified,
                    }],
                });
            }
        }
    }

    for entry in node
        .lockfile
        .locked_dependencies
        .iter()
        .chain(node.lockfile.locked_dev_dependencies.iter())
    {
        match entry.status.as_str() {
            "INVALID_NAME" => {
                discrepancies.push(Discrepancy {
                    requirement_id: format!("npm:{}", entry.name),
                    severity: Severity::Error,
                    kind: DiscrepancyKind::NameInvalid,
                    message: format!("Invalid npm package name: {}", entry.name),
                    evidence: vec![Evidence {
                        source: "package.json".to_string(),
                        observed_value: Some(entry.name.clone()),
                        confidence: Confidence::Verified,
                    }],
                });
            }
            "MISSING_LOCK_ENTRY" => {
                discrepancies.push(Discrepancy {
                    requirement_id: format!("npm:{}", entry.name),
                    severity: Severity::Error,
                    kind: DiscrepancyKind::LockfileDrift,
                    message: format!("Missing lockfile entry for {}", entry.name),
                    evidence: vec![Evidence {
                        source: "package-lock.json".to_string(),
                        observed_value: None,
                        confidence: Confidence::Verified,
                    }],
                });
            }
            "VALID" => {
                if entry.compatibility.as_deref() == Some("MISMATCH") {
                    discrepancies.push(Discrepancy {
                        requirement_id: format!("npm:{}", entry.name),
                        severity: Severity::Error,
                        kind: DiscrepancyKind::VersionMismatch,
                        message: format!(
                            "Locked version {} for {} does not satisfy {}",
                            entry.locked_version.as_deref().unwrap_or("-"),
                            entry.name,
                            entry.required.as_deref().unwrap_or("-")
                        ),
                        evidence: vec![Evidence {
                            source: "package-lock.json".to_string(),
                            observed_value: entry.locked_version.clone(),
                            confidence: Confidence::Verified,
                        }],
                    });
                }
                if let Some(inst) = entry.installation.as_deref()
                    && matches!(inst, "DRIFT" | "NOT INSTALLED" | "NAME MISMATCH")
                {
                    discrepancies.push(Discrepancy {
                        requirement_id: format!("npm:{}", entry.name),
                        severity: Severity::Warning,
                        kind: DiscrepancyKind::InstalledDrift,
                        message: format!("{} installation status: {}", entry.name, inst),
                        evidence: vec![Evidence {
                            source: format!("node_modules/{}/package.json", entry.name),
                            observed_value: Some(inst.to_string()),
                            confidence: Confidence::Verified,
                        }],
                    });
                }
            }
            _ => {}
        }
    }
}

pub fn inspect_project(
    config_path: &Path,
    probe: &dyn HostProbe,
    runner: &dyn CommandRunner,
) -> Result<InspectionReport, Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(config_path)?;
    let config: ForgeConfig = toml::from_str(&contents)?;

    if config.project.name.trim().is_empty() {
        return Err("Project name cannot be empty".into());
    }

    let project_dir = config_path
        .parent()
        .ok_or("Could not determine project directory")?;

    let package: Option<PackageJson> = read_package_json(project_dir)?;
    let node_inspection = match &package {
        Some(pkg) => Some(inspect_node_project(project_dir, pkg)?),
        None => None,
    };
    let rust_inspection = inspect_rust_project(project_dir)?;
    let python_inspection = inspect_python_project(project_dir)?;
    let system_inspection = inspect_system_project(project_dir, &config);

    let mut ecosystems = Vec::new();
    let mut requirements = Vec::new();
    let mut discrepancies = Vec::new();

    if let Some(pkg) = &package {
        ecosystems.push(Ecosystem::Node);
        if let Some(node_req) = &pkg.engines.node {
            requirements.push(Requirement {
                id: "runtime:node".to_string(),
                ecosystem: Ecosystem::Node,
                constraint: node_req.clone(),
                origin: "package.json#engines.node".to_string(),
            });
            if let Some(forge_node) = &config.runtimes.node
                && forge_node != node_req
            {
                discrepancies.push(Discrepancy {
                    requirement_id: "runtime:node".to_string(),
                    severity: Severity::Warning,
                    kind: DiscrepancyKind::Conflict,
                    message: format!(
                        "Conflicting Node.js declarations: package.json#engines.node ({node_req}) vs forge.toml#runtimes.node ({forge_node})"
                    ),
                    evidence: vec![
                        Evidence {
                            source: "package.json#engines.node".to_string(),
                            observed_value: Some(node_req.clone()),
                            confidence: Confidence::Verified,
                        },
                        Evidence {
                            source: "forge.toml#runtimes.node".to_string(),
                            observed_value: Some(forge_node.clone()),
                            confidence: Confidence::Verified,
                        },
                    ],
                });
            }
            if let Some(nvmrc) = node_inspection.as_ref().and_then(|n| n.nvmrc.as_ref())
                && check_npm_requirement(node_req, nvmrc) == "MISMATCH"
            {
                discrepancies.push(Discrepancy {
                    requirement_id: "runtime:node".to_string(),
                    severity: Severity::Warning,
                    kind: DiscrepancyKind::Conflict,
                    message: format!(
                        "Conflicting Node.js declarations: package.json#engines.node ({node_req}) vs .nvmrc ({nvmrc})"
                    ),
                    evidence: vec![
                        Evidence {
                            source: "package.json#engines.node".to_string(),
                            observed_value: Some(node_req.clone()),
                            confidence: Confidence::Verified,
                        },
                        Evidence {
                            source: ".nvmrc".to_string(),
                            observed_value: Some(nvmrc.clone()),
                            confidence: Confidence::Verified,
                        },
                    ],
                });
            }
        } else if let Some(forge_node) = &config.runtimes.node {
            requirements.push(Requirement {
                id: "runtime:node".to_string(),
                ecosystem: Ecosystem::Node,
                constraint: forge_node.clone(),
                origin: "forge.toml#runtimes.node".to_string(),
            });
        }

        for (name, spec) in pkg.dependencies.iter().chain(pkg.dev_dependencies.iter()) {
            if let Some(spec_str) = spec.as_str() {
                requirements.push(Requirement {
                    id: format!("npm:{name}"),
                    ecosystem: Ecosystem::Node,
                    constraint: spec_str.to_string(),
                    origin: "package.json".to_string(),
                });
            }
        }
    } else if let Some(forge_node) = &config.runtimes.node {
        ecosystems.push(Ecosystem::Node);
        requirements.push(Requirement {
            id: "runtime:node".to_string(),
            ecosystem: Ecosystem::Node,
            constraint: forge_node.clone(),
            origin: "forge.toml#runtimes.node".to_string(),
        });
    }

    let effective_python_req = if let Some(py) = &python_inspection {
        ecosystems.push(Ecosystem::Python);
        collect_python_requirements_and_discrepancies(
            py,
            &config,
            &mut requirements,
            &mut discrepancies,
        )
    } else if let Some(py_req) = &config.runtimes.python {
        ecosystems.push(Ecosystem::Python);
        requirements.push(Requirement {
            id: "runtime:python".to_string(),
            ecosystem: Ecosystem::Python,
            constraint: py_req.clone(),
            origin: "forge.toml#runtimes.python".to_string(),
        });
        Some(py_req.clone())
    } else {
        None
    };

    let effective_rust_req = if let Some(rust) = &rust_inspection {
        ecosystems.push(Ecosystem::Rust);
        collect_rust_requirements_and_discrepancies(
            rust,
            &config,
            &mut requirements,
            &mut discrepancies,
        )
    } else if let Some(rust_req) = &config.runtimes.rust {
        ecosystems.push(Ecosystem::Rust);
        requirements.push(Requirement {
            id: "runtime:rust".to_string(),
            ecosystem: Ecosystem::Rust,
            constraint: rust_req.clone(),
            origin: "forge.toml#runtimes.rust".to_string(),
        });
        Some(rust_req.clone())
    } else {
        None
    };

    let mut host = inspect_host(probe, runner);

    if let Some(sys) = &system_inspection {
        ecosystems.push(Ecosystem::System);
        collect_system_requirements_and_check_host(
            sys,
            &mut host,
            runner,
            &mut requirements,
            &mut discrepancies,
        );
    }

    let effective_node_req = package
        .as_ref()
        .and_then(|p| p.engines.node.as_deref())
        .or_else(|| node_inspection.as_ref().and_then(|n| n.nvmrc.as_deref()))
        .or(config.runtimes.node.as_deref());

    let runtime_specs = [
        ("Node.js", "runtime:node", effective_node_req, "node"),
        (
            "Python",
            "runtime:python",
            effective_python_req.as_deref(),
            "python3",
        ),
        (
            "Rust",
            "runtime:rust",
            effective_rust_req.as_deref(),
            "rustc",
        ),
    ];

    let mut runtime_checks = Vec::new();
    for (name, req_id, required, command) in runtime_specs {
        let Some(required) = required else {
            continue;
        };

        let detected_rt = host.runtimes.get(command);
        let raw_version = detected_rt.and_then(|rt| rt.raw_version_output.clone());
        let active = detected_rt.and_then(|rt| rt.active.as_ref());
        let shadowed = detected_rt.is_some_and(|rt| rt.shadowed);

        match raw_version {
            Some(installed) => {
                let status = check_compatibility(name, required, &installed, runner);
                let binary_path = active.map(|a| a.path.clone());
                let manager = active.map(|a| a.manager);

                if status == "MISMATCH" {
                    discrepancies.push(Discrepancy {
                        requirement_id: req_id.to_string(),
                        severity: Severity::Error,
                        kind: DiscrepancyKind::VersionMismatch,
                        message: format!(
                            "{name} version mismatch: required {required}, detected {installed}"
                        ),
                        evidence: vec![Evidence {
                            source: binary_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| command.to_string()),
                            observed_value: Some(installed.clone()),
                            confidence: Confidence::Verified,
                        }],
                    });
                } else if status == "UNVERIFIED" {
                    discrepancies.push(Discrepancy {
                        requirement_id: req_id.to_string(),
                        severity: Severity::Warning,
                        kind: DiscrepancyKind::Unverified,
                        message: format!(
                            "{name} compatibility unverified: required {required}, detected {installed}"
                        ),
                        evidence: vec![Evidence {
                            source: command.to_string(),
                            observed_value: Some(installed.clone()),
                            confidence: Confidence::Unverified,
                        }],
                    });
                }

                if shadowed {
                    discrepancies.push(Discrepancy {
                        requirement_id: req_id.to_string(),
                        severity: Severity::Info,
                        kind: DiscrepancyKind::Shadowed,
                        message: format!(
                            "{name} has multiple candidates or is resolved through a shim"
                        ),
                        evidence: vec![Evidence {
                            source: binary_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| command.to_string()),
                            observed_value: Some(installed.clone()),
                            confidence: Confidence::Inferred,
                        }],
                    });
                }

                runtime_checks.push(RuntimeCheck {
                    name: name.to_string(),
                    required: required.to_string(),
                    detected: Some(installed),
                    status: status.to_string(),
                    binary_path,
                    manager,
                    shadowed,
                });
            }
            None => {
                discrepancies.push(Discrepancy {
                    requirement_id: req_id.to_string(),
                    severity: Severity::Error,
                    kind: DiscrepancyKind::Missing,
                    message: format!("{name} not found on PATH (required: {required})"),
                    evidence: vec![Evidence {
                        source: format!("PATH:{command}"),
                        observed_value: None,
                        confidence: Confidence::Verified,
                    }],
                });

                runtime_checks.push(RuntimeCheck {
                    name: name.to_string(),
                    required: required.to_string(),
                    detected: None,
                    status: "MISSING".to_string(),
                    binary_path: None,
                    manager: None,
                    shadowed: false,
                });
            }
        }
    }

    if let Some(node) = &node_inspection {
        collect_node_discrepancies(node, &mut discrepancies);
    }

    for req in &requirements {
        if let Some(tool) = req.id.strip_prefix("build-tool:") {
            let found = host
                .build_tools
                .get(tool)
                .and_then(|info| info.resolved_path.as_ref())
                .is_some();
            if !found {
                let message = if tool == "cc" {
                    "Build prerequisite 'cc' (C compiler/linker) not found on PATH; required to compile Rust crates".to_string()
                } else {
                    format!(
                        "Build prerequisite '{tool}' not found on PATH ({})",
                        req.constraint
                    )
                };
                discrepancies.push(Discrepancy {
                    requirement_id: req.id.clone(),
                    severity: Severity::Error,
                    kind: DiscrepancyKind::Missing,
                    message,
                    evidence: vec![Evidence {
                        source: format!("PATH:{tool}"),
                        observed_value: Some(format!(
                            "searched {} PATH entries",
                            host.path_entries.len()
                        )),
                        confidence: Confidence::Verified,
                    }],
                });
            }
        }
    }

    let project = ProjectProfile {
        name: config.project.name,
        root: project_dir.to_path_buf(),
        config_path: config_path.to_path_buf(),
        ecosystems,
        requirements,
        node: node_inspection,
        rust: rust_inspection,
        python: python_inspection,
        system: system_inspection,
    };

    let plan = build_environment_plan(&project, &host, &runtime_checks, &discrepancies).ok();

    Ok(InspectionReport {
        schema_version: "1.0".to_string(),
        project,
        host,
        runtime_checks,
        discrepancies,
        plan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::CommandOutput;
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockHostProbe {
        files: HashMap<PathBuf, String>,
        env: HashMap<String, String>,
        executables: HashSet<PathBuf>,
    }

    impl MockHostProbe {
        fn new() -> Self {
            Self {
                files: HashMap::new(),
                env: HashMap::new(),
                executables: HashSet::new(),
            }
        }
    }

    impl HostProbe for MockHostProbe {
        fn read_file(&self, path: &Path) -> Option<String> {
            self.files.get(path).cloned()
        }
        fn path_env(&self) -> Option<String> {
            self.env.get("PATH").cloned()
        }
        fn env_var(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn is_executable(&self, path: &Path) -> bool {
            self.executables.contains(path)
        }
        fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
            Some(path.to_path_buf())
        }
        fn read_dir_names(&self, _path: &Path) -> Vec<String> {
            Vec::new()
        }
        fn arch(&self) -> &str {
            "x86_64"
        }
    }

    struct MockCommandRunner {
        responses: HashMap<(String, Vec<String>), CommandOutput>,
    }

    impl MockCommandRunner {
        fn new() -> Self {
            Self {
                responses: HashMap::new(),
            }
        }

        fn set(&mut self, program: &str, args: &[&str], stdout: &str) {
            self.responses.insert(
                (
                    program.to_string(),
                    args.iter().map(|s| s.to_string()).collect(),
                ),
                CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                },
            );
        }
    }

    impl CommandRunner for MockCommandRunner {
        fn run(&self, program: &str, args: &[&str]) -> Option<CommandOutput> {
            let key = (
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            );
            self.responses.get(&key).cloned()
        }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "forge-analysis-test-{}-{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn inspects_project_and_detects_conflict_and_mismatch() {
        let dir = TempDir::new();
        let config_path = dir.path.join("forge.toml");
        fs::write(
            &config_path,
            "[project]\nname = \"demo\"\n\n[runtimes]\nnode = \"20\"\nrust = \"stable\"\n",
        )
        .unwrap();
        fs::write(
            dir.path.join("package.json"),
            r#"{ "engines": { "node": "22" }, "dependencies": { "react": "^19.0.0" } }"#,
        )
        .unwrap();

        let mut probe = MockHostProbe::new();
        probe.files.insert(
            PathBuf::from("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian\n".to_string(),
        );
        probe.env.insert("PATH".to_string(), "/usr/bin".to_string());
        probe.executables.insert(PathBuf::from("/usr/bin/node"));
        probe.executables.insert(PathBuf::from("/usr/bin/rustc"));

        let mut runner = MockCommandRunner::new();
        runner.set("/usr/bin/node", &["--version"], "v24.0.0\n");
        runner.set("/usr/bin/rustc", &["--version"], "rustc 1.85.0\n");
        runner.set(
            "rustup",
            &["show", "active-toolchain"],
            "stable-x86_64-unknown-linux-gnu (default)\n",
        );

        let report = inspect_project(&config_path, &probe, &runner).unwrap();
        assert_eq!(report.project.name, "demo");
        assert_eq!(report.host.os.distro_family, "debian");

        let node_check = report
            .runtime_checks
            .iter()
            .find(|r| r.name == "Node.js")
            .unwrap();
        assert_eq!(node_check.status, "MISMATCH");

        let rust_check = report
            .runtime_checks
            .iter()
            .find(|r| r.name == "Rust")
            .unwrap();
        assert_eq!(rust_check.status, "COMPATIBLE");

        assert!(report
            .discrepancies
            .iter()
            .any(|d| d.kind == DiscrepancyKind::Conflict));
        assert!(report
            .discrepancies
            .iter()
            .any(|d| d.kind == DiscrepancyKind::VersionMismatch));
        assert!(report.plan.is_some());
    }

    #[test]
    fn inspects_multi_ecosystem_project() {
        let dir = TempDir::new();
        let config_path = dir.path.join("forge.toml");
        fs::write(
            &config_path,
            "[project]\nname = \"polyglot\"\n\n[system]\npackages = [\"openssl\"]\n",
        )
        .unwrap();
        fs::write(
            dir.path.join("package.json"),
            r#"{ "engines": { "node": "22" } }"#,
        )
        .unwrap();
        fs::write(
            dir.path.join("Cargo.toml"),
            "[package]\nname = \"poly\"\nrust-version = \"1.80\"\n",
        )
        .unwrap();
        fs::write(
            dir.path.join("pyproject.toml"),
            "[project]\nname = \"poly-py\"\nrequires-python = \">=3.12\"\n",
        )
        .unwrap();

        let mut probe = MockHostProbe::new();
        probe.files.insert(
            PathBuf::from("/etc/os-release"),
            "ID=arch\nNAME=\"Arch Linux\"\n".to_string(),
        );
        probe.env.insert("PATH".to_string(), "/usr/bin".to_string());
        probe.executables.insert(PathBuf::from("/usr/bin/node"));
        probe.executables.insert(PathBuf::from("/usr/bin/rustc"));
        probe.executables.insert(PathBuf::from("/usr/bin/python3"));

        let mut runner = MockCommandRunner::new();
        runner.set("/usr/bin/node", &["--version"], "v22.14.0\n");
        runner.set("/usr/bin/rustc", &["--version"], "rustc 1.85.0\n");
        runner.set("/usr/bin/python3", &["--version"], "Python 3.13.1\n");
        runner.set("pacman", &["-Q", "openssl"], "openssl 3.4.0-1\n");

        let report = inspect_project(&config_path, &probe, &runner).unwrap();
        assert!(report.project.ecosystems.contains(&Ecosystem::Node));
        assert!(report.project.ecosystems.contains(&Ecosystem::Rust));
        assert!(report.project.ecosystems.contains(&Ecosystem::Python));
        assert!(report.project.ecosystems.contains(&Ecosystem::System));
        assert!(report.runtime_checks.iter().all(|r| r.status == "COMPATIBLE"));
    }

    #[test]
    fn detects_missing_cc_build_prerequisite_on_rust_project() {
        let dir = TempDir::new();
        let config_path = dir.path.join("forge.toml");
        fs::write(&config_path, "[project]\nname = \"rust-app\"\n").unwrap();
        fs::write(
            dir.path.join("Cargo.toml"),
            "[package]\nname = \"rust-app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let mut probe = MockHostProbe::new();
        probe.files.insert(
            PathBuf::from("/etc/os-release"),
            "ID=ubuntu\nID_LIKE=debian\nNAME=\"Ubuntu\"\n".to_string(),
        );
        probe.env.insert("PATH".to_string(), "/usr/bin".to_string());
        probe.executables.insert(PathBuf::from("/usr/bin/rustc"));

        let mut runner = MockCommandRunner::new();
        runner.set("/usr/bin/rustc", &["--version"], "rustc 1.85.0\n");

        let report = inspect_project(&config_path, &probe, &runner).unwrap();
        let cc_disc = report
            .discrepancies
            .iter()
            .find(|d| d.requirement_id == "build-tool:cc")
            .expect("should report missing build-tool:cc discrepancy");
        assert_eq!(cc_disc.severity, Severity::Error);
        assert_eq!(cc_disc.kind, DiscrepancyKind::Missing);
    }
}
