use crate::analysis::inspect_project;
use crate::executor::{execute_plan, ConsentPolicy, RealPrivilegeEscalator};
use crate::host::{RealCommandRunner, RealHostProbe};
use crate::model::{
    ActionOutcome, ExecutionReport, InspectionReport, LockedEntryReport, NodeDependencyReport,
    NodeLockfileReport, StatusReport,
};
use crate::state::{check_status, save_snapshot};
use clap::{Parser, Subcommand, ValueEnum};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
}

#[derive(Parser)]
#[command(name = "forge", version, about = "Development environment manager")]
pub struct Cli {
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,

    #[arg(long, global = true)]
    pub verbose: bool,

    #[arg(long, global = true)]
    pub project: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Initialize a new project
    Init { name: PathBuf },

    /// Inspect and validate the project environment
    Plan,

    /// Execute the proposed environment plan with explicit consent gates
    Apply {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        approve_project_writes: bool,
        #[arg(long)]
        approve_user_env: bool,
        #[arg(long)]
        approve_scripts: bool,
        #[arg(long)]
        approve_system: bool,
        #[arg(long)]
        approve_compensation: bool,
    },

    /// Check live environment status and detect drift against saved snapshot
    #[command(alias = "check")]
    Status {
        /// Save the current verified inspection snapshot to .forge/state.json
        #[arg(long)]
        save: bool,
    },
}

pub fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Init { name } => init_project(&name),
        Commands::Plan => {
            let config_path = find_config(cli.project.as_deref())?;
            let probe = RealHostProbe;
            let runner = RealCommandRunner;
            let report = inspect_project(&config_path, &probe, &runner)?;

            match cli.format {
                OutputFormat::Human => {
                    print!("{}", format_human_report(&report, cli.verbose));
                }
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
            }

            Ok(())
        }
        Commands::Apply {
            dry_run,
            yes,
            approve_project_writes,
            approve_user_env,
            approve_scripts,
            approve_system,
            approve_compensation,
        } => {
            let config_path = find_config(cli.project.as_deref())?;
            let probe = RealHostProbe;
            let runner = RealCommandRunner;
            let report = inspect_project(&config_path, &probe, &runner)?;
            let plan = report
                .plan
                .as_ref()
                .ok_or("Could not construct an EnvironmentPlan")?;

            let policy = ConsentPolicy {
                dry_run,
                approve_project_writes: approve_project_writes || yes,
                approve_user_env: approve_user_env || yes,
                approve_scripts,
                approve_system,
                approve_destructive: false,
                approve_compensation,
            };

            let escalator = RealPrivilegeEscalator;
            let exec_report = execute_plan(
                plan,
                &report.host,
                &report.project.root,
                &policy,
                &runner,
                &escalator,
            );

            match cli.format {
                OutputFormat::Human => print!("{}", format_execution_report(&exec_report)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&exec_report)?),
            }

            if !exec_report.preflight_ok
                || exec_report
                    .records
                    .iter()
                    .any(|r| r.outcome == ActionOutcome::Failed)
            {
                return Err("forge apply did not complete cleanly".into());
            }

            let all_succeeded = exec_report
                .records
                .iter()
                .all(|r| r.outcome == ActionOutcome::Succeeded);

            if !dry_run && exec_report.preflight_ok && all_succeeded {
                let post_report = inspect_project(&config_path, &probe, &runner)?;
                save_snapshot(&report.project.root, &post_report)?;
            }

            Ok(())
        }
        Commands::Status { save } => {
            let config_path = find_config(cli.project.as_deref())?;
            let probe = RealHostProbe;
            let runner = RealCommandRunner;

            if save {
                let report = inspect_project(&config_path, &probe, &runner)?;
                save_snapshot(&report.project.root, &report)?;
            }

            let status = check_status(&config_path, &probe, &runner)?;
            match cli.format {
                OutputFormat::Human => print!("{}", format_status_report(&status)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&status)?),
            }

            if status.drift_detected {
                return Err("Environment drift or discrepancies detected".into());
            }

            Ok(())
        }
    }
}

pub fn init_project(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(path)?;

    let config_path = path.join("forge.toml");

    if config_path.exists() {
        return Err("forge.toml already exists; refusing to overwrite".into());
    }

    let project_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("my-project");

    let config = format!(
        "[project]\nname = \"{project_name}\"\n\n[runtimes]\n# node = \"22\"\n# python = \"3.13\"\n# rust = \"stable\"\n"
    );

    fs::write(&config_path, config)?;

    println!("Initialized project: {project_name}");
    Ok(())
}

pub fn find_config(project: Option<&Path>) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(path) = project {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        let mut current = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        loop {
            let candidate = current.join("forge.toml");
            if candidate.is_file() {
                return Ok(candidate);
            }
            if !current.pop() {
                break;
            }
        }
        return Err(format!(
            "Could not find forge.toml in {} or any parent directory",
            path.display()
        )
        .into());
    }

    let mut current = std::env::current_dir()?;

    loop {
        let candidate = current.join("forge.toml");

        if candidate.is_file() {
            return Ok(candidate);
        }

        if !current.pop() {
            break;
        }
    }

    Err("Could not find forge.toml in this directory or any parent directory".into())
}

fn format_locked_group(out: &mut String, title: &str, entries: &[LockedEntryReport]) {
    let _ = writeln!(out, "\n{title}");

    if entries.is_empty() {
        let _ = writeln!(out, "  None declared.");
        return;
    }

    for entry in entries {
        match entry.status.as_str() {
            "INVALID_NAME" => {
                let _ = writeln!(out, "  {:<24} INVALID PACKAGE NAME", entry.name);
            }
            "UNSUPPORTED_REQUIREMENT" => {
                let _ = writeln!(out, "  {:<24} UNSUPPORTED REQUIREMENT FORMAT", entry.name);
            }
            "MISSING_LOCK_ENTRY" => {
                let _ = writeln!(out, "  {:<24} LOCK ENTRY MISSING", entry.name);
            }
            "UNKNOWN_LOCKED_VERSION" => {
                let _ = writeln!(out, "  {:<24} LOCKED VERSION UNKNOWN", entry.name);
            }
            "VALID" => {
                let required = entry
                    .required
                    .as_deref()
                    .unwrap_or("<non-string specification>");
                let locked_version = entry.locked_version.as_deref().unwrap_or("-");
                let compatibility = entry.compatibility.as_deref().unwrap_or("UNVERIFIED");
                let installation = entry.installation.as_deref().unwrap_or("UNVERIFIED");

                let _ = writeln!(
                    out,
                    "  {:<24} Required: {:<14} Locked: {:<12} {} | {}",
                    entry.name, required, locked_version, compatibility, installation
                );
            }
            _ => {}
        }
    }
}

fn format_lockfile(out: &mut String, lockfile: &NodeLockfileReport) {
    let _ = writeln!(out, "\nLOCKFILE INSPECTION");

    match lockfile.status.as_str() {
        "NOT_FOUND" => {
            let _ = writeln!(out, "package-lock.json: NOT FOUND");
            return;
        }
        "MALFORMED" => {
            let _ = writeln!(out, "package-lock.json: MALFORMED");
            if let Some(err) = &lockfile.error {
                let _ = writeln!(out, "  {err}");
            }
            return;
        }
        "UNSUPPORTED" => {
            let version = lockfile.version.unwrap_or(0);
            let _ = writeln!(out, "Lockfile version: {version} (UNSUPPORTED)");
            return;
        }
        "UNKNOWN_VERSION" => {
            let _ = writeln!(out, "Lockfile version: UNKNOWN");
            return;
        }
        "INVALID_STRUCTURE" => {
            let _ = writeln!(out, "package-lock.json: INVALID STRUCTURE");
            if let Some(err) = &lockfile.error {
                let _ = writeln!(out, "  {err}");
            }
            return;
        }
        "FOUND" => {
            let version = lockfile.version.unwrap_or(0);
            let _ = writeln!(out, "package-lock.json: FOUND (version {version})");
        }
        _ => return,
    }

    let _ = writeln!(out, "\nROOT DEPENDENCY VALIDATION");
    if let Some(root) = &lockfile.root_validation {
        if root.status == "MISSING_ROOT_ENTRY" {
            let _ = writeln!(out, "  Root package entry: MISSING");
        } else {
            for issue in &root.issues {
                match issue.kind.as_str() {
                    "missing_from_lockfile" => {
                        let _ = writeln!(
                            out,
                            "  {}: {} missing from lockfile",
                            issue.group, issue.name
                        );
                    }
                    "declaration_differs" => {
                        let _ = writeln!(
                            out,
                            "  {}: {} declaration differs from lockfile",
                            issue.group, issue.name
                        );
                    }
                    "exists_only_in_lockfile" => {
                        let _ = writeln!(
                            out,
                            "  {}: {} exists in lockfile but not package.json",
                            issue.group, issue.name
                        );
                    }
                    _ => {}
                }
            }
            if root.issues.is_empty() {
                let _ = writeln!(out, "  ROOT DECLARATIONS: MATCH");
            } else {
                let _ = writeln!(out, "  ROOT DECLARATIONS: {} ISSUE(S)", root.issues.len());
            }
        }
    }

    format_locked_group(
        out,
        "LOCKED PRODUCTION DEPENDENCIES",
        &lockfile.locked_dependencies,
    );
    format_locked_group(
        out,
        "LOCKED DEVELOPMENT DEPENDENCIES",
        &lockfile.locked_dev_dependencies,
    );
}

fn format_dependency_group(out: &mut String, title: &str, deps: &[NodeDependencyReport]) {
    let _ = writeln!(out, "\n{title}");

    if deps.is_empty() {
        let _ = writeln!(out, "  None declared.");
        return;
    }

    for dep in deps {
        if let Some(installed_version) = &dep.installed_version {
            let _ = writeln!(
                out,
                "  {:<24} Required: {:<16} Installed: {:<14} {}",
                dep.name, dep.required, installed_version, dep.compatibility
            );
        } else {
            let _ = writeln!(
                out,
                "  {:<24} Required: {:<16} {}",
                dep.name, dep.required, dep.installed_status
            );
        }
    }
}

pub fn format_human_report(report: &InspectionReport, verbose: bool) -> String {
    let mut out = String::new();

    let _ = writeln!(out, "FORGE ENVIRONMENT INSPECTION");
    let _ = writeln!(out, "Project: {}", report.project.name);
    let _ = writeln!(
        out,
        "Configuration: {}",
        report.project.config_path.display()
    );

    if verbose {
        let distro = report
            .host
            .os
            .name
            .as_deref()
            .or(report.host.os.id.as_deref())
            .unwrap_or("unknown");
        let version = report.host.os.version_id.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "Host: {} {} ({}, family: {})",
            distro, version, report.host.os.arch, report.host.os.distro_family
        );
    }

    if let Some(node) = &report.project.node {
        let _ = writeln!(out, "\nPACKAGE.JSON DISCOVERY");

        if let Some(node_req) = &node.engines_node {
            let _ = writeln!(out, "Node.js requirement: {node_req}");
        }

        let _ = writeln!(out, "Scripts: {}", node.scripts.len());
        for (name, command) in &node.scripts {
            let _ = writeln!(out, "  {name}: {command}");
        }

        format_lockfile(&mut out, &node.lockfile);

        let _ = writeln!(out, "\nDEPENDENCY INSPECTION");
        let _ = writeln!(
            out,
            "node_modules: {}",
            if node.node_modules_found {
                "FOUND"
            } else {
                "NOT FOUND"
            }
        );

        format_dependency_group(&mut out, "PRODUCTION DEPENDENCIES", &node.dependencies);
        format_dependency_group(
            &mut out,
            "DEVELOPMENT DEPENDENCIES",
            &node.dev_dependencies,
        );
    } else {
        let _ = writeln!(out, "\nNo package.json found.");
    }

    let _ = writeln!(
        out,
        "\n{:<12} {:<14} {:<25} STATUS",
        "RUNTIME", "REQUIRED", "DETECTED"
    );

    if report.runtime_checks.is_empty() {
        let _ = writeln!(out, "No runtimes declared.");
    } else {
        for rt in &report.runtime_checks {
            let detected = rt.detected.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "{:<12} {:<14} {:<25} {}",
                rt.name, rt.required, detected, rt.status
            );
            if verbose && let Some(path) = &rt.binary_path {
                let _ = writeln!(
                    out,
                    "  path: {} (manager: {:?}, shadowed: {})",
                    path.display(),
                    rt.manager,
                    rt.shadowed
                );
            }
        }
    }

    if let Some(rust) = &report.project.rust {
        let _ = writeln!(out, "\nRUST DISCOVERY");
        if let Some(pkg) = &rust.package_name {
            let _ = writeln!(out, "Crate: {pkg}");
        }
        if let Some(tc) = &rust.toolchain_channel {
            let _ = writeln!(out, "Toolchain channel: {tc}");
        }
        if let Some(msrv) = &rust.rust_version {
            let _ = writeln!(out, "MSRV (rust-version): {msrv}");
        }
        let _ = writeln!(
            out,
            "Cargo.lock: {}",
            if rust.lockfile_found {
                format!("FOUND ({} packages)", rust.locked_packages_count)
            } else {
                "NOT FOUND".to_string()
            }
        );
    }

    if let Some(py) = &report.project.python {
        let _ = writeln!(out, "\nPYTHON DISCOVERY");
        if let Some(name) = &py.project_name {
            let _ = writeln!(out, "Package: {name}");
        }
        if let Some(req) = &py.requires_python {
            let _ = writeln!(out, "requires-python: {req}");
        }
        if let Some(pv) = &py.python_version_file {
            let _ = writeln!(out, ".python-version: {pv}");
        }
        let _ = writeln!(
            out,
            "Virtualenv: {}",
            if py.venv_found { "FOUND" } else { "NOT FOUND" }
        );
    }

    if let Some(sys) = &report.project.system {
        let _ = writeln!(out, "\nSYSTEM & SERVICES");
        let _ = writeln!(
            out,
            "Packages: {}, Services: {}, Dockerfile: {}, Compose: {}",
            sys.required_packages.len(),
            sys.required_services.len(),
            sys.dockerfile_found,
            sys.compose_file_found
        );
    }

    if !report.host.build_tools.is_empty() {
        let _ = writeln!(out, "\nHOST BUILD PREREQUISITES");
        for (tool, info) in &report.host.build_tools {
            match &info.resolved_path {
                Some(path) => {
                    let ver = info.version.as_deref().unwrap_or("unknown version");
                    let _ = writeln!(out, "  {tool}: FOUND ({}, {ver})", path.display());
                }
                None => {
                    let _ = writeln!(out, "  {tool}: MISSING");
                }
            }
        }
    }

    if let Some(plan) = &report.plan
        && !plan.actions.is_empty()
    {
        let _ = writeln!(out, "\nPROPOSED ENVIRONMENT PLAN ({})", plan.plan_id);
        for action in &plan.actions {
            let _ = writeln!(
                out,
                "  [{}] {} -> {} (risk: {:?}, scripts: {})",
                action.id,
                action.target,
                action.command.join(" "),
                action.risk_level,
                action.executes_scripts
            );
        }
    }

    let _ = writeln!(out, "\nInspection complete. No system changes made.");
    out
}

pub fn format_execution_report(report: &ExecutionReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "FORGE APPLY ({}){}",
        report.plan_id,
        if report.dry_run { " [DRY RUN]" } else { "" }
    );
    if !report.preflight_ok {
        let _ = writeln!(
            out,
            "Preflight FAILED: project manifests or host state drifted since planning."
        );
        return out;
    }
    if report.records.is_empty() {
        let _ = writeln!(out, "No actions required. Environment is up to date.");
        return out;
    }
    for rec in &report.records {
        let _ = writeln!(out, "  {:<28} {:?}", rec.action_id, rec.outcome);
        if !rec.stderr.trim().is_empty() {
            let _ = writeln!(out, "    {}", rec.stderr.trim());
        }
        if let Some(comp) = &rec.compensation_offered {
            let _ = writeln!(
                out,
                "    compensation available: {} (`{}`)",
                comp.description,
                comp.command.join(" ")
            );
        }
    }
    out
}

pub fn format_status_report(status: &StatusReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "FORGE STATUS: {}", status.project_name);
    let _ = writeln!(
        out,
        "Snapshot: {} (integrity valid: {})",
        if status.snapshot_found {
            "FOUND"
        } else {
            "NOT FOUND"
        },
        status.snapshot_integrity_valid
    );
    let _ = writeln!(
        out,
        "Drift detected: {}",
        if status.drift_detected { "YES" } else { "NO" }
    );
    for drift in &status.drifts {
        let _ = writeln!(out, "  [{}] {}", drift.kind, drift.message);
    }
    for d in &status.discrepancies {
        let _ = writeln!(out, "  [{:?}] {}: {}", d.severity, d.requirement_id, d.message);
    }
    out
}
