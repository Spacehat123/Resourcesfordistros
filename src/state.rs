use crate::analysis::inspect_project;
use crate::host::{CommandRunner, HostProbe};
use crate::model::{DriftItem, ForgeSnapshot, InspectionReport, Severity, StatusReport};
use crate::planner::{compute_host_fingerprint, compute_manifest_hash};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub fn snapshot_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".forge").join("state.json")
}

/// Computes a SHA-256 integrity digest over snapshot metadata.
/// Note: This detects accidental corruption only, not adversarial tampering,
/// since `.forge/state.json` is stored locally without an external MAC/signature.
fn compute_integrity(
    project_name: &str,
    host_fingerprint: &str,
    manifest_hash: &str,
    discrepancy_count: usize,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(project_name.as_bytes());
    hasher.update(b"|");
    hasher.update(host_fingerprint.as_bytes());
    hasher.update(b"|");
    hasher.update(manifest_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(discrepancy_count.to_string().as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn build_snapshot(report: &InspectionReport) -> ForgeSnapshot {
    let host_fingerprint = compute_host_fingerprint(&report.host);
    let manifest_hash = compute_manifest_hash(&report.project.root);
    let discrepancy_count = report.discrepancies.len();
    let integrity_sha256 = compute_integrity(
        &report.project.name,
        &host_fingerprint,
        &manifest_hash,
        discrepancy_count,
    );

    ForgeSnapshot {
        schema_version: "1.0".to_string(),
        project_name: report.project.name.clone(),
        host_fingerprint,
        manifest_hash,
        discrepancy_count,
        integrity_sha256,
    }
}

pub fn save_snapshot(
    project_dir: &Path,
    report: &InspectionReport,
) -> Result<ForgeSnapshot, Box<dyn std::error::Error>> {
    let snap = build_snapshot(report);
    let path = snapshot_path(project_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&snap)?;
    fs::write(path, json)?;
    Ok(snap)
}

pub fn check_status(
    config_path: &Path,
    probe: &dyn HostProbe,
    runner: &dyn CommandRunner,
) -> Result<StatusReport, Box<dyn std::error::Error>> {
    let report = inspect_project(config_path, probe, runner)?;
    let snap_file = snapshot_path(&report.project.root);

    let mut snapshot_found = false;
    let mut snapshot_integrity_valid = true;
    let mut drifts = Vec::new();

    if snap_file.is_file() {
        snapshot_found = true;
        let raw = fs::read_to_string(&snap_file)?;
        match serde_json::from_str::<ForgeSnapshot>(&raw) {
            Ok(snap) => {
                let expected_hash = compute_integrity(
                    &snap.project_name,
                    &snap.host_fingerprint,
                    &snap.manifest_hash,
                    snap.discrepancy_count,
                );
                if expected_hash != snap.integrity_sha256 {
                    snapshot_integrity_valid = false;
                    drifts.push(DriftItem {
                        kind: "snapshot_integrity".to_string(),
                        message: "Saved .forge/state.json failed integrity check".to_string(),
                    });
                }
                let live_manifest = compute_manifest_hash(&report.project.root);
                if live_manifest != snap.manifest_hash {
                    drifts.push(DriftItem {
                        kind: "manifest_drift".to_string(),
                        message: "Project manifest or lockfile changed since last snapshot"
                            .to_string(),
                    });
                }
                let live_host = compute_host_fingerprint(&report.host);
                if live_host != snap.host_fingerprint {
                    drifts.push(DriftItem {
                        kind: "host_drift".to_string(),
                        message: "Host runtime or system package state changed since last snapshot"
                            .to_string(),
                    });
                }
            }
            Err(_) => {
                snapshot_integrity_valid = false;
                drifts.push(DriftItem {
                    kind: "snapshot_corrupt".to_string(),
                    message: "Saved .forge/state.json is malformed".to_string(),
                });
            }
        }
    }

    let has_blocking_discrepancies = report
        .discrepancies
        .iter()
        .any(|d| matches!(d.severity, Severity::Error | Severity::Warning));

    let drift_detected = !drifts.is_empty() || !snapshot_integrity_valid || has_blocking_discrepancies;

    Ok(StatusReport {
        schema_version: "1.0".to_string(),
        project_name: report.project.name,
        snapshot_found,
        snapshot_integrity_valid,
        drift_detected,
        drifts,
        discrepancies: report.discrepancies,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::CommandOutput;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            static C: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "forge-state-test-{}-{}",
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

    struct MockProbe {
        env: HashMap<String, String>,
        execs: HashSet<PathBuf>,
    }
    impl HostProbe for MockProbe {
        fn read_file(&self, _path: &Path) -> Option<String> {
            None
        }
        fn path_env(&self) -> Option<String> {
            self.env.get("PATH").cloned()
        }
        fn env_var(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn is_executable(&self, path: &Path) -> bool {
            self.execs.contains(path)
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

    struct MockRunner;
    impl CommandRunner for MockRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> Option<CommandOutput> {
            None
        }
    }

    #[test]
    fn detects_manifest_drift_and_snapshot_tampering() {
        let dir = TempDir::new();
        let cfg = dir.0.join("forge.toml");
        fs::write(&cfg, "[project]\nname = \"state-demo\"\n").unwrap();

        let probe = MockProbe {
            env: HashMap::new(),
            execs: HashSet::new(),
        };
        let report = inspect_project(&cfg, &probe, &MockRunner).unwrap();
        save_snapshot(&dir.0, &report).unwrap();

        let clean = check_status(&cfg, &probe, &MockRunner).unwrap();
        assert!(clean.snapshot_found);
        assert!(clean.snapshot_integrity_valid);
        assert!(!clean.drift_detected);

        // Mutate manifest
        fs::write(
            &cfg,
            "[project]\nname = \"state-demo\"\n\n[runtimes]\nnode = \"22\"\n",
        )
        .unwrap();
        let drifted = check_status(&cfg, &probe, &MockRunner).unwrap();
        assert!(drifted.drift_detected);
        assert!(drifted.drifts.iter().any(|d| d.kind == "manifest_drift"));

        // Tamper snapshot
        let snap_p = snapshot_path(&dir.0);
        let tampered = fs::read_to_string(&snap_p)
            .unwrap()
            .replace("state-demo", "tampered");
        fs::write(&snap_p, tampered).unwrap();
        let invalid = check_status(&cfg, &probe, &MockRunner).unwrap();
        assert!(!invalid.snapshot_integrity_valid);
    }
}
