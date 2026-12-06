use crate::host::CommandRunner;
use crate::model::{
    Confidence, Discrepancy, DiscrepancyKind, Ecosystem, Evidence, ForgeConfig, Requirement,
    RustProjectInspection, Severity,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Default)]
struct CargoToml {
    package: Option<CargoPackage>,
    #[serde(default)]
    dependencies: BTreeMap<String, toml::Value>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct CargoPackage {
    name: Option<String>,
    #[serde(rename = "rust-version")]
    rust_version: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct RustToolchainToml {
    toolchain: Option<RustToolchainSection>,
}

#[derive(Debug, Deserialize, Default)]
struct RustToolchainSection {
    channel: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct CargoLock {
    version: Option<u32>,
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Debug, Deserialize, Default)]
struct CargoLockPackage {
    name: String,
}

fn format_dep_spec(val: &toml::Value) -> String {
    match val {
        toml::Value::String(s) => s.clone(),
        toml::Value::Table(t) => t
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                t.get("path")
                    .and_then(|v| v.as_str())
                    .map(|p| format!("path:{p}"))
            })
            .or_else(|| {
                t.get("git")
                    .and_then(|v| v.as_str())
                    .map(|g| format!("git:{g}"))
            })
            .unwrap_or_else(|| "*".to_string()),
        _ => "*".to_string(),
    }
}

pub fn read_rust_toolchain(project_dir: &Path) -> Option<String> {
    let toml_path = project_dir.join("rust-toolchain.toml");
    if toml_path.is_file()
        && let Ok(raw) = fs::read_to_string(&toml_path)
        && let Ok(parsed) = toml::from_str::<RustToolchainToml>(&raw)
        && let Some(channel) = parsed.toolchain.and_then(|t| t.channel)
    {
        let trimmed = channel.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    let plain_path = project_dir.join("rust-toolchain");
    if plain_path.is_file()
        && let Ok(raw) = fs::read_to_string(&plain_path)
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if let Ok(parsed) = toml::from_str::<RustToolchainToml>(trimmed)
                && let Some(channel) = parsed.toolchain.and_then(|t| t.channel)
            {
                return Some(channel.trim().to_string());
            }
            return Some(trimmed.to_string());
        }
    }

    None
}

pub fn inspect_rust_project(
    project_dir: &Path,
) -> Result<Option<RustProjectInspection>, Box<dyn std::error::Error>> {
    let cargo_path = project_dir.join("Cargo.toml");
    if !cargo_path.is_file() {
        return Ok(None);
    }

    let raw = fs::read_to_string(&cargo_path)?;
    let cargo: CargoToml = toml::from_str(&raw)?;

    let package_name = cargo.package.as_ref().and_then(|p| p.name.clone());
    let rust_version = cargo.package.as_ref().and_then(|p| p.rust_version.clone());
    let toolchain_channel = read_rust_toolchain(project_dir);

    let dependencies: BTreeMap<String, String> = cargo
        .dependencies
        .iter()
        .map(|(k, v)| (k.clone(), format_dep_spec(v)))
        .collect();
    let dev_dependencies: BTreeMap<String, String> = cargo
        .dev_dependencies
        .iter()
        .map(|(k, v)| (k.clone(), format_dep_spec(v)))
        .collect();

    let lock_path = project_dir.join("Cargo.lock");
    let mut lockfile_found = false;
    let mut lockfile_version = None;
    let mut locked_packages_count = 0;
    let mut missing_from_lockfile = Vec::new();

    if lock_path.is_file() {
        lockfile_found = true;
        let lock_raw = fs::read_to_string(&lock_path)?;
        let lock: CargoLock = toml::from_str(&lock_raw)?;
        lockfile_version = lock.version;
        locked_packages_count = lock.package.len();
        let locked_names: HashSet<String> = lock.package.into_iter().map(|p| p.name).collect();
        for dep in dependencies.keys().chain(dev_dependencies.keys()) {
            if !locked_names.contains(dep) {
                missing_from_lockfile.push(dep.clone());
            }
        }
    }

    Ok(Some(RustProjectInspection {
        package_name,
        rust_version,
        toolchain_channel,
        lockfile_found,
        lockfile_version,
        locked_packages_count,
        dependencies,
        dev_dependencies,
        missing_from_lockfile,
    }))
}

pub fn check_rust_compatibility(
    required: &str,
    detected_rustc: &str,
    runner: &dyn CommandRunner,
) -> &'static str {
    let req_trimmed = required.trim();
    if matches!(req_trimmed, "stable" | "beta" | "nightly")
        || req_trimmed.starts_with("stable-")
        || req_trimmed.starts_with("nightly-")
        || req_trimmed.starts_with("beta-")
    {
        return match runner.run("rustup", &["show", "active-toolchain"]) {
            Some(output) if output.success => {
                if output
                    .stdout
                    .split_whitespace()
                    .next()
                    .is_some_and(|name| name.starts_with(req_trimmed))
                {
                    "COMPATIBLE"
                } else {
                    "MISMATCH"
                }
            }
            _ => "UNVERIFIED",
        };
    }

    // Try semver comparison against rustc X.Y.Z
    let Some(det_token) = detected_rustc
        .split_whitespace()
        .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
    else {
        return "UNVERIFIED";
    };

    let Ok(det_ver) = semver::Version::parse(det_token) else {
        return "UNVERIFIED";
    };

    // If required is a plain version like "1.80" or "1.80.0", treat as MSRV (>=)
    let req_str = if req_trimmed.chars().all(|c| c.is_ascii_digit() || c == '.') {
        format!(">={req_trimmed}")
    } else {
        req_trimmed.to_string()
    };

    match semver::VersionReq::parse(&req_str) {
        Ok(req) => {
            if req.matches(&det_ver) {
                "COMPATIBLE"
            } else {
                "MISMATCH"
            }
        }
        Err(_) => "UNVERIFIED",
    }
}

pub fn collect_rust_requirements_and_discrepancies(
    rust: &RustProjectInspection,
    config: &ForgeConfig,
    requirements: &mut Vec<Requirement>,
    discrepancies: &mut Vec<Discrepancy>,
) -> Option<String> {
    let effective = rust
        .toolchain_channel
        .clone()
        .or_else(|| rust.rust_version.clone())
        .or_else(|| config.runtimes.rust.clone());

    requirements.push(Requirement {
        id: "build-tool:cc".to_string(),
        ecosystem: Ecosystem::System,
        constraint: "C compiler/linker on PATH".to_string(),
        origin: "Cargo.toml (Rust build prerequisite)".to_string(),
    });

    if let Some(channel) = &rust.toolchain_channel {
        requirements.push(Requirement {
            id: "runtime:rust".to_string(),
            ecosystem: Ecosystem::Rust,
            constraint: channel.clone(),
            origin: "rust-toolchain.toml".to_string(),
        });
        if let Some(forge_rust) = &config.runtimes.rust
            && forge_rust != channel
        {
            discrepancies.push(Discrepancy {
                requirement_id: "runtime:rust".to_string(),
                severity: Severity::Warning,
                kind: DiscrepancyKind::Conflict,
                message: format!(
                    "Conflicting Rust declarations: rust-toolchain.toml ({channel}) vs forge.toml#runtimes.rust ({forge_rust})"
                ),
                evidence: vec![
                    Evidence {
                        source: "rust-toolchain.toml".to_string(),
                        observed_value: Some(channel.clone()),
                        confidence: Confidence::Verified,
                    },
                    Evidence {
                        source: "forge.toml#runtimes.rust".to_string(),
                        observed_value: Some(forge_rust.clone()),
                        confidence: Confidence::Verified,
                    },
                ],
            });
        }
    } else if let Some(msrv) = &rust.rust_version {
        requirements.push(Requirement {
            id: "runtime:rust".to_string(),
            ecosystem: Ecosystem::Rust,
            constraint: msrv.clone(),
            origin: "Cargo.toml#package.rust-version".to_string(),
        });
    } else if let Some(forge_rust) = &config.runtimes.rust {
        requirements.push(Requirement {
            id: "runtime:rust".to_string(),
            ecosystem: Ecosystem::Rust,
            constraint: forge_rust.clone(),
            origin: "forge.toml#runtimes.rust".to_string(),
        });
    }

    for (name, spec) in rust.dependencies.iter().chain(rust.dev_dependencies.iter()) {
        requirements.push(Requirement {
            id: format!("cargo:{name}"),
            ecosystem: Ecosystem::Rust,
            constraint: spec.clone(),
            origin: "Cargo.toml".to_string(),
        });
    }

    if !rust.lockfile_found {
        discrepancies.push(Discrepancy {
            requirement_id: "rust:lockfile".to_string(),
            severity: Severity::Warning,
            kind: DiscrepancyKind::Missing,
            message: "Cargo.lock not found".to_string(),
            evidence: vec![Evidence {
                source: "Cargo.lock".to_string(),
                observed_value: None,
                confidence: Confidence::Verified,
            }],
        });
    } else {
        for missing in &rust.missing_from_lockfile {
            discrepancies.push(Discrepancy {
                requirement_id: format!("cargo:{missing}"),
                severity: Severity::Error,
                kind: DiscrepancyKind::LockfileDrift,
                message: format!("Crate {missing} declared in Cargo.toml is missing from Cargo.lock"),
                evidence: vec![Evidence {
                    source: "Cargo.lock".to_string(),
                    observed_value: None,
                    confidence: Confidence::Verified,
                }],
            });
        }
    }

    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::CommandOutput;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockRunner(Option<String>);
    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[&str]) -> Option<CommandOutput> {
            if program == "rustup" && args == ["show", "active-toolchain"] {
                return self.0.as_ref().map(|s| CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: s.clone(),
                    stderr: String::new(),
                });
            }
            None
        }
    }

    struct TempDir(PathBuf);
    use std::path::PathBuf;
    impl TempDir {
        fn new() -> Self {
            static C: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "forge-rust-test-{}-{}",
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

    #[test]
    fn checks_msrv_and_toolchain_channel() {
        let runner = MockRunner(Some("stable-x86_64-unknown-linux-gnu (default)\n".into()));
        assert_eq!(
            check_rust_compatibility("stable", "rustc 1.85.0", &runner),
            "COMPATIBLE"
        );
        assert_eq!(
            check_rust_compatibility("1.80", "rustc 1.85.0", &runner),
            "COMPATIBLE"
        );
        assert_eq!(
            check_rust_compatibility("1.90", "rustc 1.85.0", &runner),
            "MISMATCH"
        );
    }

    #[test]
    fn inspects_cargo_toml_toolchain_and_lockfile_drift() {
        let dir = TempDir::new();
        fs::write(
            dir.0.join("Cargo.toml"),
            "[package]\nname = \"crate-a\"\nrust-version = \"1.80\"\n\n[dependencies]\nserde = \"1.0\"\ntokio = \"1.0\"\n",
        )
        .unwrap();
        fs::write(
            dir.0.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        )
        .unwrap();
        fs::write(
            dir.0.join("Cargo.lock"),
            "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n",
        )
        .unwrap();

        let insp = inspect_rust_project(&dir.0).unwrap().unwrap();
        assert_eq!(insp.package_name.as_deref(), Some("crate-a"));
        assert_eq!(insp.toolchain_channel.as_deref(), Some("stable"));
        assert_eq!(insp.missing_from_lockfile, vec!["tokio".to_string()]);
    }
}
