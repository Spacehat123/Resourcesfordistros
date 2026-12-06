use crate::host::{check_system_package, check_systemd_service, CommandRunner};
use crate::model::{
    Confidence, Discrepancy, DiscrepancyKind, Ecosystem, Evidence, ForgeConfig, HostProfile,
    Requirement, ServiceStatus, Severity, SystemPackageStatus, SystemProjectInspection,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub fn inspect_system_project(
    project_dir: &Path,
    config: &ForgeConfig,
) -> Option<SystemProjectInspection> {
    let dockerfile = project_dir.join("Dockerfile");
    let compose = ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"]
        .iter()
        .map(|f| project_dir.join(f))
        .find(|p| p.is_file());

    let dockerfile_found = dockerfile.is_file();
    let compose_file_found = compose.is_some();

    let mut exposed_ports = BTreeSet::new();
    if dockerfile_found
        && let Ok(raw) = fs::read_to_string(&dockerfile)
    {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("EXPOSE ") {
                for port in rest.split_whitespace() {
                    exposed_ports.insert(port.to_string());
                }
            }
        }
    }

    if let Some(compose_path) = compose
        && let Ok(raw) = fs::read_to_string(compose_path)
    {
        let mut in_ports = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("ports:") {
                in_ports = true;
                continue;
            }
            if in_ports {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    exposed_ports.insert(item.trim().trim_matches('"').trim_matches('\'').to_string());
                } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    in_ports = false;
                }
            }
        }
    }

    if config.system.packages.is_empty()
        && config.system.services.is_empty()
        && !dockerfile_found
        && !compose_file_found
    {
        return None;
    }

    Some(SystemProjectInspection {
        required_packages: config.system.packages.clone(),
        required_services: config.system.services.clone(),
        dockerfile_found,
        compose_file_found,
        exposed_ports: exposed_ports.into_iter().collect(),
    })
}

pub fn collect_system_requirements_and_check_host(
    sys: &SystemProjectInspection,
    host: &mut HostProfile,
    runner: &dyn CommandRunner,
    requirements: &mut Vec<Requirement>,
    discrepancies: &mut Vec<Discrepancy>,
) {
    for pkg in &sys.required_packages {
        requirements.push(Requirement {
            id: format!("system:{pkg}"),
            ecosystem: Ecosystem::System,
            constraint: "installed".to_string(),
            origin: "forge.toml#system.packages".to_string(),
        });

        let status = check_system_package(&host.os.distro_family, pkg, runner);
        host.system_packages.insert(pkg.clone(), status.clone());

        match status {
            SystemPackageStatus::Missing => {
                discrepancies.push(Discrepancy {
                    requirement_id: format!("system:{pkg}"),
                    severity: Severity::Error,
                    kind: DiscrepancyKind::Missing,
                    message: format!("System package '{pkg}' is not installed"),
                    evidence: vec![Evidence {
                        source: format!("pkgdb:{}", host.os.distro_family),
                        observed_value: None,
                        confidence: Confidence::Verified,
                    }],
                });
            }
            SystemPackageStatus::Unverified => {
                discrepancies.push(Discrepancy {
                    requirement_id: format!("system:{pkg}"),
                    severity: Severity::Info,
                    kind: DiscrepancyKind::Unverified,
                    message: format!("Could not verify system package '{pkg}' on distro '{}'", host.os.distro_family),
                    evidence: vec![Evidence {
                        source: format!("pkgdb:{}", host.os.distro_family),
                        observed_value: None,
                        confidence: Confidence::Unverified,
                    }],
                });
            }
            SystemPackageStatus::Installed { .. } => {}
        }
    }

    for svc in &sys.required_services {
        requirements.push(Requirement {
            id: format!("service:{svc}"),
            ecosystem: Ecosystem::Service,
            constraint: "active".to_string(),
            origin: "forge.toml#system.services".to_string(),
        });

        let status = check_systemd_service(svc, runner);
        host.services.insert(svc.clone(), status);

        if status == ServiceStatus::Inactive {
            discrepancies.push(Discrepancy {
                requirement_id: format!("service:{svc}"),
                severity: Severity::Warning,
                kind: DiscrepancyKind::Missing,
                message: format!("System service '{svc}' is not active"),
                evidence: vec![Evidence {
                    source: format!("systemd:{svc}"),
                    observed_value: Some("inactive".to_string()),
                    confidence: Confidence::Verified,
                }],
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::CommandOutput;
    use crate::model::{OsInfo, ProjectConfig, SystemConfig};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new() -> Self {
            static C: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "forge-sys-test-{}-{}",
                std::process::id(),
                C.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockRunner;
    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Option<CommandOutput> {
            if program == "pacman" && args == ["-Q", "openssl"] {
                return Some(CommandOutput {
                    success: false,
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: "not found".into(),
                });
            }
            if program == "systemctl" && args == ["is-active", "postgresql"] {
                return Some(CommandOutput {
                    success: false,
                    exit_code: Some(3),
                    stdout: "inactive\n".into(),
                    stderr: String::new(),
                });
            }
            None
        }
    }

    #[test]
    fn inspects_dockerfile_compose_and_host_packages() {
        let dir = TempDir::new();
        fs::write(dir.0.join("Dockerfile"), "FROM node:22\nEXPOSE 3000 9229\n").unwrap();
        fs::write(
            dir.0.join("compose.yaml"),
            "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n",
        )
        .unwrap();

        let cfg = ForgeConfig {
            project: ProjectConfig {
                name: "sys-demo".into(),
            },
            runtimes: Default::default(),
            system: SystemConfig {
                packages: vec!["openssl".into()],
                services: vec!["postgresql".into()],
            },
        };

        let sys = inspect_system_project(&dir.0, &cfg).unwrap();
        assert!(sys.dockerfile_found);
        assert!(sys.compose_file_found);
        assert!(sys.exposed_ports.contains(&"3000".to_string()));
        assert!(sys.exposed_ports.contains(&"5432:5432".to_string()));

        let mut host = HostProfile {
            os: OsInfo {
                id: Some("arch".into()),
                name: Some("Arch Linux".into()),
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
        };

        let mut reqs = Vec::new();
        let mut discs = Vec::new();
        collect_system_requirements_and_check_host(
            &sys,
            &mut host,
            &MockRunner,
            &mut reqs,
            &mut discs,
        );
        assert!(discs.iter().any(|d| d.requirement_id == "system:openssl"));
        assert!(discs.iter().any(|d| d.requirement_id == "service:postgresql"));
    }
}
