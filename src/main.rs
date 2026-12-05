use nodejs_semver::{Range, Version};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::{fs, path::{Path, PathBuf}, process};
use std::process::Command;

#[derive(Parser)]
#[command(name = "forge", version, about = "Development environment manager")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new project
    Init { name: PathBuf },

    /// Inspect and validate the project environment
    Plan,
}

#[derive(Debug, Deserialize)]
struct Config {
    project: Project,
    #[serde(default)]
    runtimes: Runtimes,
}

#[derive(Debug, Deserialize)]
struct Project {
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Runtimes {
    node: Option<String>,
    python: Option<String>,
    rust: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PackageJson {
    #[serde(default)]
    engines: PackageEngines,

    #[serde(default)]
    scripts: BTreeMap<String, String>,

    #[serde(default)]
    dependencies: BTreeMap<String, serde_json::Value>,

    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct PackageEngines {
    node: Option<String>,
}

#[derive(Debug, Deserialize)]
struct InstalledPackage {
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PackageLock {
    #[serde(rename = "lockfileVersion")]
    lockfile_version: Option<u32>,

    #[serde(default)]
    packages: BTreeMap<String, LockedPackage>,
}

#[derive(Debug, Deserialize, Default)]
struct LockedPackage {
    version: Option<String>,

    #[serde(default)]
    dependencies: BTreeMap<String, serde_json::Value>,

    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, serde_json::Value>,
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Init { name } => init_project(&name),
        Commands::Plan => plan_project(),
    };

    if let Err(error) = result {
        eprintln!("Error: {error}");
        process::exit(1);
    }
}

fn init_project(path: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(path)?;

    let config_path = path.join("forge.toml");

    if config_path.exists() {
        return Err("forge.toml already exists; refusing to overwrite".into());
    }

    let project_name = path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("my-project");

    let config = format!(
        "[project]\nname = \"{project_name}\"\n\n[runtimes]\n# node = \"22\"\n# python = \"3.13\"\n# rust = \"stable\"\n"
    );

    fs::write(&config_path, config)?;

    println!("Initialized project: {project_name}");
    Ok(())
}

fn plan_project() -> Result<(), Box<dyn std::error::Error>> {
    let config_path = find_config()?;
    let contents = fs::read_to_string(&config_path)?;
    let config: Config = toml::from_str(&contents)?;

    let project_dir = config_path
        .parent()
        .ok_or("Could not determine project directory")?;

    let package = read_package_json(project_dir)?;

    if config.project.name.trim().is_empty() {
        return Err("Project name cannot be empty".into());
    }

    println!("FORGE ENVIRONMENT INSPECTION");
    println!("Project: {}", config.project.name);
    println!("Configuration: {}", config_path.display());

    if let Some(package) = &package {
        println!("\nPACKAGE.JSON DISCOVERY");

        if let Some(node) = &package.engines.node {
            println!("Node.js requirement: {node}");
        }

        println!("Scripts: {}", package.scripts.len());
        for (name, command) in &package.scripts {
            println!("  {name}: {command}");
        }

        let node_modules = project_dir.join("node_modules");
        inspect_package_lock(project_dir, package)?;

println!("\nDEPENDENCY INSPECTION");

println!(
    "node_modules: {}",
    if node_modules.is_dir() {
        "FOUND"
    } else {
        "NOT FOUND"
    }
);

print_dependency_group(
    "PRODUCTION DEPENDENCIES",
    &package.dependencies,
    &node_modules,
);

print_dependency_group(
    "DEVELOPMENT DEPENDENCIES",
    &package.dev_dependencies,
    &node_modules,
);
        
    } else {
        println!("\nNo package.json found.");
    }

    let runtimes = [
        (
            "Node.js",
            package
                .as_ref()
                .and_then(|p| p.engines.node.as_deref())
                .or(config.runtimes.node.as_deref()),
            "node",
        ),
        ("Python", config.runtimes.python.as_deref(), "python3"),
        ("Rust", config.runtimes.rust.as_deref(), "rustc"),
    ];

    println!(
        "\n{:<12} {:<14} {:<25} STATUS",
        "RUNTIME", "REQUIRED", "DETECTED"
    );

    let mut declared = false;

    for (name, required, command) in runtimes {
        if let Some(required) = required {
            declared = true;

            match detect_runtime(command) {
                Some(installed) => {
                    let status = check_compatibility(name, required, &installed);

                    println!(
                        "{:<12} {:<14} {:<25} {}",
                        name, required, installed, status
                    );
                }
                None => {
                    println!(
                        "{:<12} {:<14} {:<25} MISSING",
                        name, required, "-"
                    );
                }
            }
        }
    }

    if !declared {
        println!("No runtimes declared.");
    }

    println!("\nInspection complete. No system changes made.");

    Ok(())
}

fn read_package_json(
    project_dir: &std::path::Path,
) -> Result<Option<PackageJson>, Box<dyn std::error::Error>> {
    let path = project_dir.join("package.json");

    if !path.is_file() {
        return Ok(None);
    }

    let contents = fs::read_to_string(path)?;
    let package: PackageJson = serde_json::from_str(&contents)?;

    Ok(Some(package))
}

fn find_config() -> Result<PathBuf, Box<dyn std::error::Error>> {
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

fn detect_runtime(command: &str) -> Option<String> {
    let output = Command::new(command)
        .arg("--version")
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let version = if output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stderr)
    } else {
        String::from_utf8_lossy(&output.stdout)
    };

    Some(version.trim().to_string())
}

fn extract_version(input: &str) -> Option<Vec<u32>> {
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

fn check_compatibility(
    runtime: &str,
    required: &str,
    detected: &str,
) -> &'static str {
    if runtime == "Rust" && required == "stable" {
        return match Command::new("rustup")
            .args(["show", "active-toolchain"])
            .output()
        {
            Ok(output) if output.status.success() => {
                let toolchain = String::from_utf8_lossy(&output.stdout);

                if toolchain.split_whitespace().next()
                    .is_some_and(|name| name.starts_with("stable"))
                {
                    "COMPATIBLE"
                } else {
                    "MISMATCH"
                }
            }
            _ => "UNVERIFIED",
        };
    }
    if runtime == "Node.js" {
    return check_npm_requirement(required, detected);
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
        .all(|(required, detected)| required == detected)
    {
        "COMPATIBLE"
    } else {
        "MISMATCH"
    }
}
fn valid_dependency_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();

    if name.starts_with('@') {
        parts.len() == 2
            && parts.iter().all(|part| {
                !part.is_empty()
                    && *part != "."
                    && *part != ".."
                    && !part.contains('\\')
            })
    } else {
        parts.len() == 1
            && !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('\\')
    }
}

fn detect_dependency(
    node_modules: &std::path::Path,
    name: &str,
) -> String {
    if !valid_dependency_name(name) {
        return "INVALID NAME".to_string();
    }

    let manifest = node_modules
        .join(name)
        .join("package.json");

    if !manifest.is_file() {
        return "MISSING".to_string();
    }

    match fs::read_to_string(manifest) {
        Ok(contents) => {
            match serde_json::from_str::<InstalledPackage>(&contents) {
                Ok(package) => match package.version {
                    Some(version) => format!("INSTALLED ({version})"),
                    None => "VERSION UNKNOWN".to_string(),
                },
                Err(_) => "UNREADABLE".to_string(),
            }
        }
        Err(_) => "UNREADABLE".to_string(),
    }
}

fn print_dependency_group(
    title: &str,
    dependencies: &BTreeMap<String, serde_json::Value>,
    node_modules: &std::path::Path,
) {
    println!("\n{title}");

    if dependencies.is_empty() {
        println!("  None declared.");
        return;
    }

    for (name, requirement) in dependencies {
        let required = requirement
            .as_str()
            .unwrap_or("<non-string specification>");

        let detected = detect_dependency(node_modules, name);

        if let Some(installed_version) = detected
            .strip_prefix("INSTALLED (")
            .and_then(|version| version.strip_suffix(')'))
        {
            let status = check_npm_requirement(
                required,
                installed_version,
            );

            println!(
                "  {:<24} Required: {:<16} Installed: {:<14} {}",
                name,
                required,
                installed_version,
                status
            );
        } else {
            println!(
                "  {:<24} Required: {:<16} {}",
                name,
                required,
                detected
            );
        }
    }
}

fn check_npm_requirement(
    required: &str,
    detected: &str,
) -> &'static str {
    let Ok(range) = Range::parse(required.trim()) else {
        return "INVALID REQUIREMENT";
    };

    // Node prints versions with a leading "v".
    let detected = detected.trim().trim_start_matches('v');

    let Ok(version) = Version::parse(detected) else {
        return "UNVERIFIED";
    };

    if version.satisfies(&range) {
        "COMPATIBLE"
    } else {
        "MISMATCH"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LockEntryStatus {
    Valid {
        compatibility: &'static str,
        installation: &'static str,
    },
    InvalidName,
    UnsupportedRequirement,
    MissingLockEntry,
    UnknownLockedVersion,
}

#[derive(Debug)]
struct LockedEntry<'a> {
    name: &'a str,
    required: Option<&'a str>,
    locked_version: Option<&'a str>,
    status: LockEntryStatus,
}

fn installation_status(
    node_modules: &Path,
    name: &str,
    locked_version: &str,
) -> &'static str {
    let installed = detect_dependency(node_modules, name);

    if let Some(installed_version) = installed
        .strip_prefix("INSTALLED (")
        .and_then(|v| v.strip_suffix(')'))
    {
        match (
            Version::parse(installed_version.trim_start_matches('v')),
            Version::parse(locked_version.trim_start_matches('v')),
        ) {
            (Ok(installed), Ok(locked)) if installed == locked => "IN SYNC",
            (Ok(_), Ok(_)) => "DRIFT",
            _ => "UNVERIFIED",
        }
    } else if installed == "MISSING" {
        "NOT INSTALLED"
    } else {
        "UNVERIFIED"
    }
}

fn validate_locked_group<'a>(
    dependencies: &'a BTreeMap<String, serde_json::Value>,
    lock: &'a PackageLock,
    node_modules: &Path,
) -> Vec<LockedEntry<'a>> {
    let mut entries = Vec::with_capacity(dependencies.len());

    for (name, requirement) in dependencies {
        let entry = if !valid_dependency_name(name) {
            LockedEntry {
                name,
                required: None,
                locked_version: None,
                status: LockEntryStatus::InvalidName,
            }
        } else if let Some(required) = requirement.as_str() {
            let key = format!("node_modules/{name}");

            match lock.packages.get(&key) {
                None => LockedEntry {
                    name,
                    required: Some(required),
                    locked_version: None,
                    status: LockEntryStatus::MissingLockEntry,
                },
                Some(locked_package) => match locked_package.version.as_deref() {
                    None => LockedEntry {
                        name,
                        required: Some(required),
                        locked_version: None,
                        status: LockEntryStatus::UnknownLockedVersion,
                    },
                    Some(locked_version) => LockedEntry {
                        name,
                        required: Some(required),
                        locked_version: Some(locked_version),
                        status: LockEntryStatus::Valid {
                            compatibility: check_npm_requirement(required, locked_version),
                            installation: installation_status(
                                node_modules,
                                name,
                                locked_version,
                            ),
                        },
                    },
                },
            }
        } else {
            LockedEntry {
                name,
                required: None,
                locked_version: None,
                status: LockEntryStatus::UnsupportedRequirement,
            }
        };

        entries.push(entry);
    }

    entries
}

fn inspect_locked_group(
    title: &str,
    dependencies: &BTreeMap<String, serde_json::Value>,
    lock: &PackageLock,
    node_modules: &Path,
) {
    println!("\n{title}");

    if dependencies.is_empty() {
        println!("  None declared.");
        return;
    }

    for entry in validate_locked_group(dependencies, lock, node_modules) {
        match entry.status {
            LockEntryStatus::InvalidName => {
                println!("  {:<24} INVALID PACKAGE NAME", entry.name);
            }
            LockEntryStatus::UnsupportedRequirement => {
                println!("  {:<24} UNSUPPORTED REQUIREMENT FORMAT", entry.name);
            }
            LockEntryStatus::MissingLockEntry => {
                println!("  {:<24} LOCK ENTRY MISSING", entry.name);
            }
            LockEntryStatus::UnknownLockedVersion => {
                println!("  {:<24} LOCKED VERSION UNKNOWN", entry.name);
            }
            LockEntryStatus::Valid {
                compatibility,
                installation,
            } => {
                let required = entry.required.unwrap_or("<non-string specification>");
                let locked_version = entry.locked_version.unwrap_or("-");

                println!(
                    "  {name:<24} Required: {required:<14} Locked: {locked_version:<12} {compatibility} | {installation}",
                    name = entry.name
                );
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RootIssue {
    MissingFromLockfile { group: &'static str, name: String },
    DeclarationDiffers { group: &'static str, name: String },
    ExistsOnlyInLockfile { group: &'static str, name: String },
}

#[derive(Debug, PartialEq, Eq)]
enum RootValidation {
    MissingRootEntry,
    Checked(Vec<RootIssue>),
}

fn validate_root_dependencies(
    package: &PackageJson,
    lock: &PackageLock,
) -> RootValidation {
    let Some(root) = lock.packages.get("") else {
        return RootValidation::MissingRootEntry;
    };

    let groups = [
        (
            "dependencies",
            &package.dependencies,
            &root.dependencies,
        ),
        (
            "devDependencies",
            &package.dev_dependencies,
            &root.dev_dependencies,
        ),
    ];

    let mut issues = Vec::new();

    for (group_name, declared, locked) in groups {
        for (name, requirement) in declared {
            match locked.get(name) {
                None => issues.push(RootIssue::MissingFromLockfile {
                    group: group_name,
                    name: name.clone(),
                }),
                Some(locked_requirement) if locked_requirement != requirement => {
                    issues.push(RootIssue::DeclarationDiffers {
                        group: group_name,
                        name: name.clone(),
                    });
                }
                _ => {}
            }
        }

        for name in locked.keys() {
            if !declared.contains_key(name) {
                issues.push(RootIssue::ExistsOnlyInLockfile {
                    group: group_name,
                    name: name.clone(),
                });
            }
        }
    }

    RootValidation::Checked(issues)
}

fn inspect_root_dependencies(
    package: &PackageJson,
    lock: &PackageLock,
) {
    println!("\nROOT DEPENDENCY VALIDATION");

    match validate_root_dependencies(package, lock) {
        RootValidation::MissingRootEntry => {
            println!("  Root package entry: MISSING");
        }
        RootValidation::Checked(issues) => {
            for issue in &issues {
                match issue {
                    RootIssue::MissingFromLockfile { group, name } => {
                        println!("  {group}: {name} missing from lockfile");
                    }
                    RootIssue::DeclarationDiffers { group, name } => {
                        println!("  {group}: {name} declaration differs from lockfile");
                    }
                    RootIssue::ExistsOnlyInLockfile { group, name } => {
                        println!("  {group}: {name} exists in lockfile but not package.json");
                    }
                }
            }

            if issues.is_empty() {
                println!("  ROOT DECLARATIONS: MATCH");
            } else {
                println!("  ROOT DECLARATIONS: {} ISSUE(S)", issues.len());
            }
        }
    }
}

#[derive(Debug)]
enum LockfileParse {
    Loaded(PackageLock),
    Malformed(String),
    UnsupportedVersion(u32),
    UnknownVersion,
}

fn parse_lockfile(contents: &str) -> LockfileParse {
    let lock: PackageLock = match serde_json::from_str(contents) {
        Ok(lock) => lock,
        Err(error) => return LockfileParse::Malformed(error.to_string()),
    };

    match lock.lockfile_version {
        Some(2 | 3) => LockfileParse::Loaded(lock),
        Some(version) => LockfileParse::UnsupportedVersion(version),
        None => LockfileParse::UnknownVersion,
    }
}

fn inspect_package_lock(
    project_dir: &Path,
    package: &PackageJson,
) -> Result<(), Box<dyn std::error::Error>> {
    let lock_path = project_dir.join("package-lock.json");

    println!("\nLOCKFILE INSPECTION");

    if !lock_path.is_file() {
        println!("package-lock.json: NOT FOUND");
        return Ok(());
    }

    let contents = fs::read_to_string(&lock_path)?;

    let lock = match parse_lockfile(&contents) {
        LockfileParse::Loaded(lock) => lock,
        LockfileParse::Malformed(error) => {
            println!("package-lock.json: MALFORMED");
            println!("  {error}");
            return Ok(());
        }
        LockfileParse::UnsupportedVersion(version) => {
            println!("Lockfile version: {version} (UNSUPPORTED)");
            return Ok(());
        }
        LockfileParse::UnknownVersion => {
            println!("Lockfile version: UNKNOWN");
            return Ok(());
        }
    };

    println!(
        "package-lock.json: FOUND (version {})",
        lock.lockfile_version.unwrap()
    );

    let node_modules = project_dir.join("node_modules");

    inspect_root_dependencies(package, &lock);

    inspect_locked_group(
        "LOCKED PRODUCTION DEPENDENCIES",
        &package.dependencies,
        &lock,
        &node_modules,
    );

    inspect_locked_group(
        "LOCKED DEVELOPMENT DEPENDENCIES",
        &package.dev_dependencies,
        &lock,
        &node_modules,
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_compatible_semver() {
        assert_eq!(
            check_npm_requirement("^19.0.0", "19.1.0"),
            "COMPATIBLE"
        );
    }

    #[test]
    fn rejects_incompatible_semver() {
        assert_eq!(
            check_npm_requirement("^19.0.0", "20.0.0"),
            "MISMATCH"
        );
    }

    #[test]
    fn detects_invalid_requirement() {
        assert_eq!(
            check_npm_requirement("not-a-version", "19.1.0"),
            "INVALID REQUIREMENT"
        );
    }

    #[test]
    fn validates_scoped_package_names() {
        assert!(valid_dependency_name("@vitejs/plugin-react"));
    }

    #[test]
    fn rejects_path_traversal_package_names() {
        assert!(!valid_dependency_name("../something"));
        assert!(!valid_dependency_name("react/../../something"));
    }

    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Self-cleaning temp directory used as an isolated project fixture.
    struct TempProject {
        path: PathBuf,
    }

    impl TempProject {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "forge-test-{}-{}",
                std::process::id(),
                id
            ));

            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();

            TempProject { path }
        }

        fn node_modules(&self) -> PathBuf {
            self.path.join("node_modules")
        }

        fn install(&self, name: &str, version: &str) {
            let dir = self.node_modules().join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("package.json"),
                format!("{{\"version\":\"{version}\"}}"),
            )
            .unwrap();
        }
    }

    impl Drop for TempProject {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn package_json(contents: &str) -> PackageJson {
        serde_json::from_str(contents).unwrap()
    }

    fn package_lock(contents: &str) -> PackageLock {
        serde_json::from_str(contents).unwrap()
    }

    #[test]
    fn valid_lockfile_matches_root_declarations() {
        let package = package_json(
            r#"{
                "dependencies": { "react": "^19.0.0" },
                "devDependencies": { "vite": "^7.0.0" }
            }"#,
        );
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "dependencies": { "react": "^19.0.0" },
                        "devDependencies": { "vite": "^7.0.0" }
                    },
                    "node_modules/react": { "version": "19.1.0" },
                    "node_modules/vite": { "version": "7.0.5" }
                }
            }"#,
        );

        assert_eq!(
            validate_root_dependencies(&package, &lock),
            RootValidation::Checked(Vec::new())
        );

        let production =
            validate_locked_group(&package.dependencies, &lock, Path::new("/nonexistent"));
        assert_eq!(production.len(), 1);
        assert_eq!(
            production[0].status,
            LockEntryStatus::Valid {
                compatibility: "COMPATIBLE",
                installation: "NOT INSTALLED",
            }
        );
    }

    #[test]
    fn reports_missing_direct_dependency_lock_entry() {
        let package = package_json(r#"{ "dependencies": { "react": "^19.0.0" } }"#);
        let lock = package_lock(r#"{ "lockfileVersion": 3, "packages": { "": {} } }"#);

        let entries =
            validate_locked_group(&package.dependencies, &lock, Path::new("/nonexistent"));

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, LockEntryStatus::MissingLockEntry);
    }

    #[test]
    fn reports_locked_version_violating_declared_range() {
        let package = package_json(r#"{ "dependencies": { "react": "^19.0.0" } }"#);
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": { "dependencies": { "react": "^19.0.0" } },
                    "node_modules/react": { "version": "20.0.0" }
                }
            }"#,
        );

        let entries =
            validate_locked_group(&package.dependencies, &lock, Path::new("/nonexistent"));

        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            LockEntryStatus::Valid {
                compatibility: "MISMATCH",
                installation: "NOT INSTALLED",
            }
        );
    }

    #[test]
    fn reports_root_declaration_differing_from_package_json() {
        let package = package_json(r#"{ "dependencies": { "react": "^19.0.0" } }"#);
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": { "dependencies": { "react": "^18.0.0" } }
                }
            }"#,
        );

        assert_eq!(
            validate_root_dependencies(&package, &lock),
            RootValidation::Checked(vec![RootIssue::DeclarationDiffers {
                group: "dependencies",
                name: "react".to_string(),
            }])
        );
    }

    #[test]
    fn reports_installed_version_differing_from_locked() {
        let project = TempProject::new();
        project.install("react", "19.0.0");

        let package = package_json(r#"{ "dependencies": { "react": "^19.0.0" } }"#);
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": { "dependencies": { "react": "^19.0.0" } },
                    "node_modules/react": { "version": "19.1.0" }
                }
            }"#,
        );

        let entries =
            validate_locked_group(&package.dependencies, &lock, &project.node_modules());

        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            LockEntryStatus::Valid {
                compatibility: "COMPATIBLE",
                installation: "DRIFT",
            }
        );
    }

    #[test]
    fn reports_installed_version_matching_locked() {
        let project = TempProject::new();
        project.install("react", "19.1.0");

        let package = package_json(r#"{ "dependencies": { "react": "^19.0.0" } }"#);
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": { "dependencies": { "react": "^19.0.0" } },
                    "node_modules/react": { "version": "19.1.0" }
                }
            }"#,
        );

        let entries =
            validate_locked_group(&package.dependencies, &lock, &project.node_modules());

        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            LockEntryStatus::Valid {
                compatibility: "COMPATIBLE",
                installation: "IN SYNC",
            }
        );
    }

    #[test]
    fn reports_invalid_names_and_unsupported_specifications() {
        let package = package_json(
            r#"{ "dependencies": { "../evil": "^1.0.0", "react": 5 } }"#,
        );
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": { "dependencies": { "../evil": "^1.0.0", "react": 5 } }
                }
            }"#,
        );

        let entries =
            validate_locked_group(&package.dependencies, &lock, Path::new("/nonexistent"));

        let statuses: Vec<_> = entries.iter().map(|entry| entry.status.clone()).collect();
        assert_eq!(
            statuses,
            vec![
                LockEntryStatus::InvalidName,
                LockEntryStatus::UnsupportedRequirement,
            ]
        );
    }

    #[test]
    fn rejects_malformed_lockfile_contents() {
        assert!(matches!(
            parse_lockfile("{ this is not json"),
            LockfileParse::Malformed(_)
        ));
    }

    #[test]
    fn rejects_unsupported_and_unknown_lockfile_versions() {
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": 1, "packages": {} }"#),
            LockfileParse::UnsupportedVersion(1)
        ));
        assert!(matches!(
            parse_lockfile(r#"{ "packages": {} }"#),
            LockfileParse::UnknownVersion
        ));
    }

    #[test]
    fn accepts_supported_lockfile_versions() {
        for version in [2, 3] {
            let contents = format!(
                "{{ \"lockfileVersion\": {version}, \"packages\": {{}} }}"
            );
            assert!(matches!(parse_lockfile(&contents), LockfileParse::Loaded(_)));
        }
    }
}