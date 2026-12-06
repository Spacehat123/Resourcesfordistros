use forge::cli::{find_config, format_human_report};
use forge::host::{RealCommandRunner, RealHostProbe};
use forge::analysis::inspect_project;
use forge::model::{ExecutionReport, InspectionReport, StatusReport};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempProjectDir {
    path: PathBuf,
}

impl TempProjectDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "forge-int-test-{}-{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempProjectDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn cli_plan_json_on_my_app_is_valid_schema() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let my_app = manifest_dir.join("my-app");
    if !my_app.join("forge.toml").is_file() {
        return;
    }

    let output = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args(["--project", my_app.to_str().unwrap(), "--format", "json", "plan"])
        .output()
        .expect("failed to execute forge binary");

    assert!(
        output.status.success(),
        "forge plan --format json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed: InspectionReport =
        serde_json::from_str(&stdout).expect("JSON output must deserialize to InspectionReport");
    assert_eq!(parsed.schema_version, "1.0");
    assert_eq!(parsed.project.name, "my-app");
    assert!(!parsed.host.os.distro_family.is_empty());
    assert!(!parsed.runtime_checks.is_empty());
    assert!(parsed.plan.is_some());
}

#[test]
fn cli_init_and_plan_lifecycle() {
    let tmp = TempProjectDir::new();
    let app_dir = tmp.path.join("sample-app");

    let init_out = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args(["init", app_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(init_out.status.success());
    assert!(app_dir.join("forge.toml").is_file());

    // Refuses overwrite
    let init_again = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args(["init", app_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!init_again.status.success());

    // Plan succeeds on freshly initialized project without package.json
    let config_path = find_config(Some(&app_dir)).unwrap();
    let report = inspect_project(&config_path, &RealHostProbe, &RealCommandRunner).unwrap();
    let human = format_human_report(&report, false);
    assert!(human.contains("Project: sample-app"));
    assert!(human.contains("No package.json found."));
    assert!(human.contains("No runtimes declared."));
}

#[test]
fn cli_apply_dry_run_and_status_lifecycle() {
    let tmp = TempProjectDir::new();
    let app_dir = tmp.path.join("lifecycle-app");

    let init_out = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args(["init", app_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    // Save clean snapshot via status --save
    let status_save = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args([
            "--project",
            app_dir.to_str().unwrap(),
            "--format",
            "json",
            "status",
            "--save",
        ])
        .output()
        .unwrap();
    assert!(status_save.status.success());
    let status_parsed: StatusReport = serde_json::from_slice(&status_save.stdout).unwrap();
    assert!(status_parsed.snapshot_found);
    assert!(status_parsed.snapshot_integrity_valid);
    assert!(!status_parsed.drift_detected);

    // Mutate forge.toml to require a missing runtime so plan has an action
    fs::write(
        app_dir.join("forge.toml"),
        "[project]\nname = \"lifecycle-app\"\n\n[runtimes]\nnode = \"99.0.0\"\n",
    )
    .unwrap();

    // Status should now exit non-zero and report drift
    let status_drifted = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args([
            "--project",
            app_dir.to_str().unwrap(),
            "--format",
            "json",
            "status",
        ])
        .output()
        .unwrap();
    assert!(!status_drifted.status.success());
    let drifted_parsed: StatusReport = serde_json::from_slice(&status_drifted.stdout).unwrap();
    assert!(drifted_parsed.drift_detected);

    // Apply --dry-run --yes should succeed and report ExecutionReport
    let apply_dry = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args([
            "--project",
            app_dir.to_str().unwrap(),
            "--format",
            "json",
            "apply",
            "--dry-run",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(apply_dry.status.success());
    let exec_parsed: ExecutionReport = serde_json::from_slice(&apply_dry.stdout).unwrap();
    assert!(exec_parsed.dry_run);
    assert!(exec_parsed.preflight_ok);
    assert!(!exec_parsed.records.is_empty());
}

#[test]
fn cli_apply_skips_snapshot_on_skipped_actions_and_surfaces_write_errors() {
    let tmp = TempProjectDir::new();
    let app_dir = tmp.path.join("snap-app");

    let init_out = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args(["init", app_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    // 1. Mutate forge.toml to require a missing runtime; apply without --yes -> action is Skipped.
    //    Snapshot (.forge/state.json) MUST NOT be created.
    fs::write(
        app_dir.join("forge.toml"),
        "[project]\nname = \"snap-app\"\n\n[runtimes]\nnode = \"99.0.0\"\n",
    )
    .unwrap();

    let apply_skipped = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args([
            "--project",
            app_dir.to_str().unwrap(),
            "--format",
            "json",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(apply_skipped.status.success());
    let exec_skipped: ExecutionReport = serde_json::from_slice(&apply_skipped.stdout).unwrap();
    assert!(exec_skipped.preflight_ok);
    assert!(!exec_skipped.records.is_empty());
    assert!(!app_dir.join(".forge").join("state.json").exists());

    // 2. Restore clean forge.toml (no actions needed), but place a regular file at .forge
    //    so save_snapshot fails -> forge apply must surface the error and exit non-zero.
    fs::write(
        app_dir.join("forge.toml"),
        "[project]\nname = \"snap-app\"\n",
    )
    .unwrap();
    fs::write(app_dir.join(".forge"), "not a directory").unwrap();

    let apply_err = Command::new(env!("CARGO_BIN_EXE_forge"))
        .args([
            "--project",
            app_dir.to_str().unwrap(),
            "--format",
            "json",
            "apply",
        ])
        .output()
        .unwrap();
    assert!(!apply_err.status.success());
}
