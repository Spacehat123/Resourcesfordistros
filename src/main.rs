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
    name: Option<String>,
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PackageLock {
    #[serde(rename = "lockfileVersion")]
    lockfile_version: u32,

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
/// A single deviation from npm's package-name rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackageNameIssue {
    Empty,
    LeadingOrTrailingWhitespace,
    StartsWithPeriod,
    StartsWithHyphen,
    StartsWithUnderscore,
    ReservedName,
    MalformedScope,
    EmptyScope,
    EmptyPackageName,
    MultipleSlashes,
    NonUrlSafeCharacters,
    TooLong,
    Uppercase,
    SpecialCharacters,
    CoreModuleName,
}

/// npm separates hard errors from warnings: warnings are still accepted for
/// already-published packages (`validForOldPackages`), but not for new ones.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PackageNameValidation {
    Valid,
    LegacyOnly(Vec<PackageNameIssue>),
    Invalid(Vec<PackageNameIssue>),
}

impl PackageNameValidation {
    fn valid_for_new_packages(&self) -> bool {
        matches!(self, Self::Valid)
    }

    fn valid_for_old_packages(&self) -> bool {
        !matches!(self, Self::Invalid(_))
    }
}

fn is_node_core_module(lowercase_name: &str) -> bool {
    matches!(
        lowercase_name,
        "assert"
            | "async_hooks"
            | "buffer"
            | "child_process"
            | "cluster"
            | "console"
            | "constants"
            | "crypto"
            | "dgram"
            | "diagnostics_channel"
            | "dns"
            | "domain"
            | "events"
            | "fs"
            | "http"
            | "http2"
            | "https"
            | "inspector"
            | "module"
            | "net"
            | "os"
            | "path"
            | "perf_hooks"
            | "process"
            | "punycode"
            | "querystring"
            | "readline"
            | "repl"
            | "stream"
            | "string_decoder"
            | "sys"
            | "test"
            | "timers"
            | "tls"
            | "trace_events"
            | "tty"
            | "url"
            | "util"
            | "v8"
            | "vm"
            | "wasi"
            | "worker_threads"
            | "zlib"
    )
}

fn is_url_safe_name_character(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
}

/// Classify a package name using npm's rules.
///
/// Classifies package names using npm's distinction between hard errors and
/// legacy-only warnings. Dependency declarations may refer to packages that
/// were published under older naming rules, so those names remain acceptable
/// for inspection while still being distinguishable from new-package names.
fn classify_package_name(name: &str) -> PackageNameValidation {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if name.is_empty() {
        errors.push(PackageNameIssue::Empty);
    }
    if name.trim() != name {
        errors.push(PackageNameIssue::LeadingOrTrailingWhitespace);
    }
    if name.starts_with('.') {
        errors.push(PackageNameIssue::StartsWithPeriod);
    }
    if name.starts_with('-') {
        errors.push(PackageNameIssue::StartsWithHyphen);
    }
    if name.starts_with('_') {
        errors.push(PackageNameIssue::StartsWithUnderscore);
    }

    let lowercase = name.to_ascii_lowercase();
    if lowercase == "node_modules" || lowercase == "favicon.ico" {
        errors.push(PackageNameIssue::ReservedName);
    }

    // Split the optional `@scope/` prefix from the package segment. A scoped
    // name has exactly one slash; no segment may contain another.
    let segments = if let Some(rest) = name.strip_prefix('@') {
        match rest.split_once('/') {
            Some((scope, package)) => {
                if scope.is_empty() {
                    errors.push(PackageNameIssue::EmptyScope);
                }
                if package.is_empty() {
                    errors.push(PackageNameIssue::EmptyPackageName);
                }
                if package.contains('/') {
                    errors.push(PackageNameIssue::MultipleSlashes);
                }
                Some((Some(scope), package))
            }
            None => {
                errors.push(PackageNameIssue::MalformedScope);
                None
            }
        }
    } else if name.contains('/') {
        errors.push(PackageNameIssue::MultipleSlashes);
        None
    } else {
        Some((None, name))
    };

    if name.len() > 214 {
        warnings.push(PackageNameIssue::TooLong);
    }
    if name != lowercase {
        warnings.push(PackageNameIssue::Uppercase);
    }
    if is_node_core_module(&lowercase) {
        warnings.push(PackageNameIssue::CoreModuleName);
    }

    if let Some((scope, package)) = segments {
        for segment in scope.into_iter().chain(std::iter::once(package)) {
            if !segment.chars().all(is_url_safe_name_character) {
                errors.push(PackageNameIssue::NonUrlSafeCharacters);
            }
        }

        if package
            .chars()
            .any(|c| matches!(c, '~' | '\'' | '!' | '(' | ')' | '*'))
        {
            warnings.push(PackageNameIssue::SpecialCharacters);
        }
    }

    if !errors.is_empty() {
        PackageNameValidation::Invalid(errors)
    } else if !warnings.is_empty() {
        PackageNameValidation::LegacyOnly(warnings)
    } else {
        PackageNameValidation::Valid
    }
}

fn valid_dependency_name(name: &str) -> bool {
    let validation = classify_package_name(name);
    match &validation {
        PackageNameValidation::Valid => validation.valid_for_new_packages(),
        PackageNameValidation::LegacyOnly(_) => validation.valid_for_old_packages(),
        PackageNameValidation::Invalid(_) => false,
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
        Ok(contents) => match serde_json::from_str::<InstalledPackage>(&contents) {
            Ok(package) => {
                match package.name.as_deref() {
                    Some(installed_name) if installed_name != name => {
                        return "NAME MISMATCH".to_string();
                    }
                    None => return "NAME UNKNOWN".to_string(),
                    Some(_) => {}
                }

                match package.version {
                    Some(version) => format!("INSTALLED ({version})"),
                    None => "VERSION UNKNOWN".to_string(),
                }
            }
            Err(_) => "UNREADABLE".to_string(),
        },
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

#[derive(Clone, Debug, PartialEq, Eq)]
enum DependencySpec {
    SemverRange(String),
    Alias(String),
    Workspace(String),
    File(String),
    Link(String),
    LocalPath(String),
    Git(String),
    Tarball(String),
    DistTag(String),
    Invalid(String),
}

fn is_valid_dist_tag(spec: &str) -> bool {
    !spec.is_empty()
        && !spec.chars().any(char::is_whitespace)
        && spec
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_git_reference(spec: &str) -> bool {
    if spec.is_empty() || spec.chars().any(char::is_whitespace) {
        return false;
    }

    let without_ref = spec.split_once('#').map_or(spec, |(url, _)| url);
    if without_ref.is_empty() {
        return false;
    }

    if let Some(rest) = without_ref.strip_prefix("git+") {
        for scheme in ["https://", "http://", "ssh://"] {
            if let Some(remote) = rest.strip_prefix(scheme) {
                return remote.split_once('/').is_some_and(|(host, path)| {
                    !host.is_empty() && !path.is_empty()
                });
            }
        }
        if let Some(path) = rest.strip_prefix("file://") {
            return !path.trim_matches('/').is_empty();
        }
        return false;
    }

    if let Some(rest) = without_ref.strip_prefix("git://") {
        return rest.split('/').next().is_some_and(|host| !host.is_empty())
            && rest.contains('/');
    }

    if let Some(rest) = without_ref.strip_prefix("git@") {
        return rest.split_once(':').is_some_and(|(host, path)| {
            !host.is_empty() && !path.is_empty() && path.contains('/')
        });
    }

    for prefix in ["github:", "gitlab:", "bitbucket:", "gist:"] {
        if let Some(rest) = without_ref.strip_prefix(prefix) {
            let mut parts = rest.split('/');
            return parts.next().is_some_and(|part| !part.is_empty())
                && parts.next().is_some_and(|part| !part.is_empty())
                && parts.next().is_none();
        }
    }

    if without_ref.starts_with("https://") || without_ref.starts_with("http://") {
        let Some((_, authority_and_path)) = without_ref.split_once("://") else {
            return false;
        };
        let Some((authority, path)) = authority_and_path.split_once('/') else {
            return false;
        };
        if authority.is_empty() || path.is_empty() {
            return false;
        }
        return authority.eq_ignore_ascii_case("github.com")
            || authority.eq_ignore_ascii_case("www.github.com");
    }

    // npm's GitHub shorthand: owner/repository, optionally followed by #ref.
    let mut parts = without_ref.split('/');
    let owner = parts.next().unwrap_or_default();
    let repo = parts.next().unwrap_or_default();
    !owner.is_empty()
        && !repo.is_empty()
        && parts.next().is_none()
        && !owner.starts_with('@')
        && !owner.starts_with('.')
        && !repo.starts_with('.')
        && owner.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && repo.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_http_url(spec: &str) -> bool {
    if spec.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((scheme, rest)) = spec.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    !authority.is_empty()
        && !authority.contains('@')
        && !authority.starts_with('.')
        && !path.is_empty()
}

fn classify_registry_spec(spec: &str) -> Option<DependencySpec> {
    // Registry package specs have the form [@scope/]name[@version|range|tag].
    // Use the final '@' so scoped names retain their leading '@'.
    let suffix_at = spec.rfind('@').filter(|index| *index > 0);
    let (name, selector) = match suffix_at {
        Some(index) => (&spec[..index], Some(&spec[index + 1..])),
        None => (spec, None),
    };

    if !valid_dependency_name(name) {
        return None;
    }
    if let Some(selector) = selector {
        if selector.is_empty() {
            return None;
        }
        if Range::parse(selector).is_err() && !is_valid_dist_tag(selector) {
            return None;
        }
    }
    Some(DependencySpec::DistTag(spec.to_string()))
}

fn classify_dependency_spec(spec: &str) -> DependencySpec {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed != spec {
        return DependencySpec::Invalid(spec.to_string());
    }

    if let Some(rest) = trimmed.strip_prefix("npm:") {
        return match classify_registry_spec(rest) {
            Some(_) => DependencySpec::Alias(trimmed.to_string()),
            None => DependencySpec::Invalid(spec.to_string()),
        };
    }

    if let Some(rest) = trimmed.strip_prefix("workspace:") {
        let valid_selector = matches!(rest, "*" | "^" | "~")
            || (!rest.is_empty()
                && (Range::parse(rest).is_ok() || is_valid_dist_tag(rest)));
        return if valid_selector {
            DependencySpec::Workspace(trimmed.to_string())
        } else {
            DependencySpec::Invalid(spec.to_string())
        };
    }

    if let Some(rest) = trimmed.strip_prefix("file:") {
        return if !rest.is_empty() && !rest.chars().any(char::is_control) {
            DependencySpec::File(trimmed.to_string())
        } else {
            DependencySpec::Invalid(spec.to_string())
        };
    }

    if let Some(rest) = trimmed.strip_prefix("link:") {
        return if !rest.is_empty() && !rest.chars().any(char::is_control) {
            DependencySpec::Link(trimmed.to_string())
        } else {
            DependencySpec::Invalid(spec.to_string())
        };
    }

    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with("~/")
    {
        return DependencySpec::LocalPath(trimmed.to_string());
    }

    if valid_git_reference(trimmed) {
        return DependencySpec::Git(trimmed.to_string());
    }

    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return if valid_http_url(trimmed) {
            DependencySpec::Tarball(trimmed.to_string())
        } else {
            DependencySpec::Invalid(spec.to_string())
        };
    }

    if Range::parse(trimmed).is_ok() {
        return DependencySpec::SemverRange(trimmed.to_string());
    }

    if is_valid_dist_tag(trimmed) {
        return DependencySpec::DistTag(trimmed.to_string());
    }

    DependencySpec::Invalid(spec.to_string())
}

fn check_npm_requirement(
    required: &str,
    detected: &str,
) -> &'static str {
    match classify_dependency_spec(required) {
        DependencySpec::SemverRange(range_str) => {
            let Ok(range) = Range::parse(&range_str) else {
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
        DependencySpec::Invalid(_) => "INVALID REQUIREMENT",
        DependencySpec::Alias(_)
        | DependencySpec::Workspace(_)
        | DependencySpec::File(_)
        | DependencySpec::Link(_)
        | DependencySpec::LocalPath(_)
        | DependencySpec::Git(_)
        | DependencySpec::Tarball(_)
        | DependencySpec::DistTag(_) => "UNVERIFIED",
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
    } else if installed == "NAME MISMATCH" {
        "NAME MISMATCH"
    } else if installed == "NAME UNKNOWN" {
        "NAME UNKNOWN"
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
    InvalidStructure(String),
}

fn parse_lockfile(contents: &str) -> LockfileParse {
    let value: serde_json::Value = match serde_json::from_str(contents) {
        Ok(value) => value,
        Err(error) => return LockfileParse::Malformed(error.to_string()),
    };

    let Some(object) = value.as_object() else {
        return LockfileParse::InvalidStructure(
            "lockfile root must be a JSON object".to_string(),
        );
    };

    let version = match object.get("lockfileVersion") {
        None => return LockfileParse::UnknownVersion,
        Some(version) => match version.as_u64() {
            Some(version) if version <= u32::MAX as u64 => version as u32,
            _ => {
                return LockfileParse::InvalidStructure(
                    "`lockfileVersion` must be an integer".to_string(),
                )
            }
        },
    };

    match version {
        2 | 3 => {}
        version => return LockfileParse::UnsupportedVersion(version),
    }

    // `packages` is required for v2/v3 lockfiles. `#[serde(default)]` would
    // otherwise turn a missing field into an empty, apparently valid lockfile.
    match object.get("packages") {
        Some(serde_json::Value::Object(_)) => {}
        Some(_) => {
            return LockfileParse::InvalidStructure(
                "`packages` must be an object".to_string(),
            )
        }
        None => {
            return LockfileParse::InvalidStructure(
                "missing required `packages` field".to_string(),
            )
        }
    }

    match serde_json::from_value::<PackageLock>(value) {
        Ok(lock) => LockfileParse::Loaded(lock),
        Err(error) => LockfileParse::InvalidStructure(error.to_string()),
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
        LockfileParse::InvalidStructure(error) => {
            println!("package-lock.json: INVALID STRUCTURE");
            println!("  {error}");
            return Ok(());
        }
    };

    println!(
        "package-lock.json: FOUND (version {})",
        lock.lockfile_version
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
            check_npm_requirement("^1.2.bad", "19.1.0"),
            "INVALID REQUIREMENT"
        );
        assert_eq!(
            check_npm_requirement("", "19.1.0"),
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
            self.install_raw(
                name,
                &format!("{{\"name\":\"{name}\",\"version\":\"{version}\"}}"),
            );
        }

        fn install_raw(&self, name: &str, contents: &str) {
            let dir = self.node_modules().join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("package.json"), contents).unwrap();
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

    fn react_package() -> PackageJson {
        package_json(r#"{ "dependencies": { "react": "^19.0.0" } }"#)
    }

    /// Build a v3 lockfile with a root `react` declaration and a lock entry
    /// whose version is supplied by the caller.
    fn react_lock(locked_version: &str) -> PackageLock {
        let contents = r#"{
            "lockfileVersion": 3,
            "packages": {
                "": { "dependencies": { "react": "^19.0.0" } },
                "node_modules/react": { "version": "LOCKED" }
            }
        }"#
        .replace("LOCKED", locked_version);

        package_lock(&contents)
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

    #[test]
    fn accepts_npm_compatible_package_names() {
        for name in ["react", "vite", "@vitejs/plugin-react", "@types/node"] {
            assert!(valid_dependency_name(name), "{name} should be valid");
        }
    }

    #[test]
    fn rejects_malformed_and_prohibited_package_names() {
        for name in [
            "",
            ".",
            "..",
            "../evil",
            "react/../../evil",
            "react.js/../evil",
            "/package",
            "@",
            "@scope",
            "@scope/",
            "@/package",
            "@scope/na me",
            "react app",
            "react\t",
            "react#1",
            "react@1",
            "react%2fmeta",
        ] {
            assert!(!valid_dependency_name(name), "{name:?} should be invalid");
        }

        for name in ["@scope/Upper", "React"] {
            let validation = classify_package_name(name);
            assert!(
                !validation.valid_for_new_packages(),
                "{name:?} should not be valid for new packages"
            );
            assert!(
                validation.valid_for_old_packages(),
                "{name:?} should be valid for old packages"
            );
        }
    }

    #[test]
    fn enforces_package_name_length_limit() {
        assert!(classify_package_name(&"a".repeat(214)).valid_for_new_packages());
        assert!(!classify_package_name(&"a".repeat(215)).valid_for_new_packages());
        assert!(classify_package_name(&"a".repeat(215)).valid_for_old_packages());

        let scope = "a".repeat(210);
        let scoped = format!("@{scope}/name");
        assert!(scoped.len() > 214);
        assert!(!classify_package_name(&scoped).valid_for_new_packages());
        assert!(classify_package_name(&scoped).valid_for_old_packages());
    }

    #[test]
    fn rejects_special_characters_npm_disallows() {
        for name in [
            "react~1",
            "react!1",
            "react*1",
            "react(1)",
            "react)1",
            "@scope/na~me",
            "@scope/na(me)",
        ] {
            let validation = classify_package_name(name);
            assert!(
                !validation.valid_for_new_packages(),
                "{name:?} should not be valid for new packages"
            );
            assert!(
                validation.valid_for_old_packages(),
                "{name:?} should be valid for old packages"
            );
        }
    }

    #[test]
    fn accepts_internal_periods_and_underscores() {
        for name in [
            "lodash.merge",
            "some_package",
            "a.b_c-d",
            "@my_scope/some.pkg",
            "@scope/_pkg",
            "@scope/.pkg",
        ] {
            assert!(valid_dependency_name(name), "{name} should be valid");
        }
    }

    #[test]
    fn classifies_node_core_modules_as_legacy_only() {
        for name in ["fs", "http", "path", "crypto"] {
            let validation = classify_package_name(name);
            assert!(!validation.valid_for_new_packages());
            assert!(validation.valid_for_old_packages());
            assert_eq!(
                validation,
                PackageNameValidation::LegacyOnly(vec![PackageNameIssue::CoreModuleName])
            );
        }
    }

    #[test]
    fn classifies_dependency_specifications() {
        assert_eq!(
            classify_dependency_spec("^19.0.0"),
            DependencySpec::SemverRange("^19.0.0".to_string())
        );
        assert_eq!(
            classify_dependency_spec("npm:react@^18.0.0"),
            DependencySpec::Alias("npm:react@^18.0.0".to_string())
        );
        assert_eq!(
            classify_dependency_spec("workspace:*"),
            DependencySpec::Workspace("workspace:*".to_string())
        );
        assert_eq!(
            classify_dependency_spec("file:../local-pkg"),
            DependencySpec::File("file:../local-pkg".to_string())
        );
        assert_eq!(
            classify_dependency_spec("link:../linked-pkg"),
            DependencySpec::Link("link:../linked-pkg".to_string())
        );
        assert_eq!(
            classify_dependency_spec("./local-pkg"),
            DependencySpec::LocalPath("./local-pkg".to_string())
        );
        assert_eq!(
            classify_dependency_spec("git+https://github.com/user/repo.git"),
            DependencySpec::Git("git+https://github.com/user/repo.git".to_string())
        );
        assert_eq!(
            classify_dependency_spec("github:user/repo"),
            DependencySpec::Git("github:user/repo".to_string())
        );
        assert_eq!(
            classify_dependency_spec("user/repo"),
            DependencySpec::Git("user/repo".to_string())
        );
        assert_eq!(
            classify_dependency_spec("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"),
            DependencySpec::Tarball(
                "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz".to_string()
            )
        );
        assert_eq!(
            classify_dependency_spec("latest"),
            DependencySpec::DistTag("latest".to_string())
        );
        assert_eq!(
            classify_dependency_spec(""),
            DependencySpec::Invalid("".to_string())
        );
        assert_eq!(
            classify_dependency_spec("^1.2.bad"),
            DependencySpec::Invalid("^1.2.bad".to_string())
        );
    }

    #[test]
    fn rejects_lockfile_missing_packages_field() {
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": 3 }"#),
            LockfileParse::InvalidStructure(_)
        ));
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": 2 }"#),
            LockfileParse::InvalidStructure(_)
        ));
    }

    #[test]
    fn rejects_structurally_invalid_lockfile_fields() {
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": "3", "packages": {} }"#),
            LockfileParse::InvalidStructure(_)
        ));
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": 3, "packages": [] }"#),
            LockfileParse::InvalidStructure(_)
        ));
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": 3, "packages": { "node_modules/react": 5 } }"#),
            LockfileParse::InvalidStructure(_)
        ));
        assert!(matches!(
            parse_lockfile(r#"[1, 2, 3]"#),
            LockfileParse::InvalidStructure(_)
        ));
    }

    #[test]
    fn accepts_empty_packages_object() {
        assert!(matches!(
            parse_lockfile(r#"{ "lockfileVersion": 3, "packages": {} }"#),
            LockfileParse::Loaded(_)
        ));
    }

    #[test]
    fn reports_missing_root_package_entry() {
        let package = react_package();
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": { "node_modules/react": { "version": "19.1.0" } }
            }"#,
        );

        assert_eq!(
            validate_root_dependencies(&package, &lock),
            RootValidation::MissingRootEntry
        );
    }

    #[test]
    fn reports_missing_root_entry_for_empty_packages() {
        let package = react_package();
        let lock = package_lock(r#"{ "lockfileVersion": 3, "packages": {} }"#);

        assert_eq!(
            validate_root_dependencies(&package, &lock),
            RootValidation::MissingRootEntry
        );
    }

    #[test]
    fn reports_declared_dependency_missing_from_lockfile_root() {
        let package = react_package();
        let lock = package_lock(r#"{ "lockfileVersion": 3, "packages": { "": {} } }"#);

        assert_eq!(
            validate_root_dependencies(&package, &lock),
            RootValidation::Checked(vec![RootIssue::MissingFromLockfile {
                group: "dependencies",
                name: "react".to_string(),
            }])
        );
    }

    #[test]
    fn reports_lockfile_root_dependency_absent_from_package_json() {
        let package = package_json(r#"{}"#);
        let lock = package_lock(
            r#"{
                "lockfileVersion": 3,
                "packages": {
                    "": { "dependencies": { "react": "^19.0.0" } }
                }
            }"#,
        );

        assert_eq!(
            validate_root_dependencies(&package, &lock),
            RootValidation::Checked(vec![RootIssue::ExistsOnlyInLockfile {
                group: "dependencies",
                name: "react".to_string(),
            }])
        );
    }

    #[test]
    fn reports_malformed_installed_package_json() {
        let project = TempProject::new();
        project.install_raw("react", "{ this is not json");

        assert_eq!(
            installation_status(&project.node_modules(), "react", "19.1.0"),
            "UNVERIFIED"
        );
    }

    #[test]
    fn reports_installed_package_name_mismatch() {
        let project = TempProject::new();
        project.install_raw("react", r#"{ "name": "not-react", "version": "19.1.0" }"#);

        assert_eq!(
            installation_status(&project.node_modules(), "react", "19.1.0"),
            "NAME MISMATCH"
        );
    }

    #[test]
    fn rejects_malformed_dependency_specifications() {
        for spec in [
            "npm:",
            "npm:bad name",
            "npm:react@",
            "workspace:",
            "workspace:???",
            "file:",
            "link:",
            "git+not-a-url",
            "git+https://?",
            "git@",
            "https://",
            "https:// host/path.tgz",
        ] {
            assert_eq!(
                classify_dependency_spec(spec),
                DependencySpec::Invalid(spec.to_string()),
                "{spec:?} should be invalid"
            );
        }
    }

    #[test]
    fn accepts_non_semver_dist_tags_and_scoped_aliases() {
        assert_eq!(
            classify_dependency_spec("vnext"),
            DependencySpec::DistTag("vnext".to_string())
        );
        assert_eq!(
            classify_dependency_spec("npm:@scope/react@^18.0.0"),
            DependencySpec::Alias("npm:@scope/react@^18.0.0".to_string())
        );
    }

    #[test]
    fn reports_missing_installed_version() {
        let project = TempProject::new();
        project.install_raw("react", r#"{ "name": "react" }"#);

        assert_eq!(
            installation_status(&project.node_modules(), "react", "19.1.0"),
            "UNVERIFIED"
        );
    }

    #[test]
    fn reports_invalid_installed_version() {
        let project = TempProject::new();
        project.install("react", "banana");

        assert_eq!(
            installation_status(&project.node_modules(), "react", "19.1.0"),
            "UNVERIFIED"
        );
    }

    #[test]
    fn reports_not_installed_when_node_modules_entry_is_absent() {
        let project = TempProject::new();

        assert_eq!(
            installation_status(&project.node_modules(), "react", "19.1.0"),
            "NOT INSTALLED"
        );
    }

    #[test]
    fn reports_sync_and_drift_through_locked_group() {
        let project = TempProject::new();
        let package = react_package();

        project.install("react", "19.1.0");
        let lock = react_lock("19.1.0");
        let entries = validate_locked_group(
            &package.dependencies,
            &lock,
            &project.node_modules(),
        );
        assert_eq!(
            entries[0].status,
            LockEntryStatus::Valid {
                compatibility: "COMPATIBLE",
                installation: "IN SYNC",
            }
        );

        project.install("react", "19.0.0");
        let lock = react_lock("19.1.0");
        let entries = validate_locked_group(
            &package.dependencies,
            &lock,
            &project.node_modules(),
        );
        assert_eq!(
            entries[0].status,
            LockEntryStatus::Valid {
                compatibility: "COMPATIBLE",
                installation: "DRIFT",
            }
        );
    }
}
