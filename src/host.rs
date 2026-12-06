use crate::model::{
    DetectedRuntime, HostProfile, OsInfo, PackageManagerInfo, RuntimeCandidate, RuntimeManager,
    ServiceStatus, SystemPackageStatus,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Option<CommandOutput>;
}

pub trait HostProbe: Send + Sync {
    fn read_file(&self, path: &Path) -> Option<String>;
    fn path_env(&self) -> Option<String>;
    fn env_var(&self, name: &str) -> Option<String>;
    fn is_executable(&self, path: &Path) -> bool;
    fn canonicalize(&self, path: &Path) -> Option<PathBuf>;
    fn read_dir_names(&self, path: &Path) -> Vec<String>;
    fn arch(&self) -> &str;
}

pub struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Option<CommandOutput> {
        let output = Command::new(program).args(args).output().ok()?;
        Some(CommandOutput {
            success: output.status.success(),
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }
}

pub struct RealHostProbe;

impl HostProbe for RealHostProbe {
    fn read_file(&self, path: &Path) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn path_env(&self) -> Option<String> {
        std::env::var("PATH").ok()
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn is_executable(&self, path: &Path) -> bool {
        if !path.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(path) {
                return meta.permissions().mode() & 0o111 != 0;
            }
            false
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    fn canonicalize(&self, path: &Path) -> Option<PathBuf> {
        fs::canonicalize(path).ok()
    }

    fn read_dir_names(&self, path: &Path) -> Vec<String> {
        let Ok(entries) = fs::read_dir(path) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }

    fn arch(&self) -> &str {
        std::env::consts::ARCH
    }
}

fn unquote_os_release_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn infer_distro_family(id: Option<&str>, id_like: &[String]) -> String {
    let mut candidates = Vec::new();
    if let Some(id) = id {
        candidates.push(id.to_ascii_lowercase());
    }
    for like in id_like {
        candidates.push(like.to_ascii_lowercase());
    }

    for c in &candidates {
        match c.as_str() {
            "debian" | "ubuntu" | "linuxmint" | "pop" => return "debian".to_string(),
            "arch" | "manjaro" | "endeavouros" => return "arch".to_string(),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" => {
                return "fedora".to_string()
            }
            "nixos" => return "nixos".to_string(),
            "alpine" => return "alpine".to_string(),
            "opensuse" | "opensuse-tumbleweed" | "opensuse-leap" | "sles" => {
                return "suse".to_string()
            }
            _ => {}
        }
    }

    "unknown".to_string()
}

pub fn parse_os_release(contents: &str, arch: &str, kernel: Option<String>) -> OsInfo {
    let mut id = None;
    let mut name = None;
    let mut version_id = None;
    let mut id_like = Vec::new();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let val = unquote_os_release_value(value);
        match key.trim() {
            "ID" => id = Some(val),
            "NAME" => name = Some(val),
            "VERSION_ID" => version_id = Some(val),
            "ID_LIKE" => {
                id_like = val
                    .split_whitespace()
                    .map(str::to_string)
                    .collect();
            }
            _ => {}
        }
    }

    let distro_family = infer_distro_family(id.as_deref(), &id_like);

    OsInfo {
        id,
        name,
        version_id,
        id_like,
        distro_family,
        arch: arch.to_string(),
        kernel,
    }
}

pub fn split_path_env(path_env: Option<&str>) -> Vec<PathBuf> {
    let Some(raw) = path_env else {
        return Vec::new();
    };
    std::env::split_paths(raw)
        .filter(|p| !p.as_os_str().is_empty())
        .collect()
}

pub fn resolve_command_on_path(
    probe: &dyn HostProbe,
    path_entries: &[PathBuf],
    command: &str,
) -> Option<PathBuf> {
    for dir in path_entries {
        let candidate = dir.join(command);
        if probe.is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn infer_manager_and_shim(path: &Path, resolved: Option<&Path>) -> (RuntimeManager, bool) {
    let path_str = path.to_string_lossy();
    let resolved_str = resolved
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let is_shim = path_str.contains("/shims/")
        || path_str.contains("/.pyenv/shims")
        || path_str.contains("/mise/shims")
        || resolved_str.ends_with("/rustup")
        || resolved_str.ends_with("/rustup-init");

    let manager = if path_str.contains("/.nvm/") || resolved_str.contains("/.nvm/") {
        RuntimeManager::Nvm
    } else if path_str.contains("/fnm") || resolved_str.contains("/fnm") {
        RuntimeManager::Fnm
    } else if path_str.contains("/mise/") || resolved_str.contains("/mise/") {
        RuntimeManager::Mise
    } else if path_str.contains("/.pyenv/") || resolved_str.contains("/.pyenv/") {
        RuntimeManager::Pyenv
    } else if path_str.contains("/.cargo/")
        || path_str.contains("/.rustup/")
        || resolved_str.contains("/.rustup/")
        || resolved_str.ends_with("/rustup")
    {
        RuntimeManager::Rustup
    } else if path_str.starts_with("/usr/")
        || path_str.starts_with("/bin/")
        || path_str.starts_with("/sbin/")
        || path_str.starts_with("/nix/")
    {
        RuntimeManager::System
    } else {
        RuntimeManager::Unknown
    };

    (manager, is_shim)
}

fn home_dir(probe: &dyn HostProbe) -> Option<PathBuf> {
    probe.env_var("HOME").map(PathBuf::from)
}

fn probe_manager_candidates(probe: &dyn HostProbe, command: &str) -> Vec<RuntimeCandidate> {
    let mut candidates = Vec::new();
    let home = home_dir(probe);

    match command {
        "node" => {
            // NVM: $NVM_DIR/versions/node/<ver>/bin/node
            let nvm_dir = probe
                .env_var("NVM_DIR")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".nvm")));
            if let Some(dir) = nvm_dir {
                let versions_dir = dir.join("versions").join("node");
                for ver in probe.read_dir_names(&versions_dir) {
                    let bin = versions_dir.join(&ver).join("bin").join("node");
                    if probe.is_executable(&bin) {
                        candidates.push(RuntimeCandidate {
                            resolved_path: probe.canonicalize(&bin),
                            path: bin,
                            version: Some(ver),
                            manager: RuntimeManager::Nvm,
                            is_shim: false,
                            active: false,
                        });
                    }
                }
            }

            // FNM: $FNM_DIR/node-versions/<ver>/installation/bin/node
            let fnm_dir = probe
                .env_var("FNM_DIR")
                .map(PathBuf::from)
                .or_else(|| {
                    probe
                        .env_var("XDG_DATA_HOME")
                        .map(|d| PathBuf::from(d).join("fnm"))
                })
                .or_else(|| home.as_ref().map(|h| h.join(".local/share/fnm")));
            if let Some(dir) = fnm_dir {
                let versions_dir = dir.join("node-versions");
                for ver in probe.read_dir_names(&versions_dir) {
                    let bin = versions_dir
                        .join(&ver)
                        .join("installation")
                        .join("bin")
                        .join("node");
                    if probe.is_executable(&bin) {
                        candidates.push(RuntimeCandidate {
                            resolved_path: probe.canonicalize(&bin),
                            path: bin,
                            version: Some(ver),
                            manager: RuntimeManager::Fnm,
                            is_shim: false,
                            active: false,
                        });
                    }
                }
            }

            // MISE: $MISE_DATA_DIR/installs/node/<ver>/bin/node
            let mise_dir = probe
                .env_var("MISE_DATA_DIR")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".local/share/mise")));
            if let Some(dir) = mise_dir {
                let versions_dir = dir.join("installs").join("node");
                for ver in probe.read_dir_names(&versions_dir) {
                    let bin = versions_dir.join(&ver).join("bin").join("node");
                    if probe.is_executable(&bin) {
                        candidates.push(RuntimeCandidate {
                            resolved_path: probe.canonicalize(&bin),
                            path: bin,
                            version: Some(ver),
                            manager: RuntimeManager::Mise,
                            is_shim: false,
                            active: false,
                        });
                    }
                }
            }
        }
        "python3" => {
            // PYENV: $PYENV_ROOT/versions/<ver>/bin/python3
            let pyenv_root = probe
                .env_var("PYENV_ROOT")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".pyenv")));
            if let Some(dir) = pyenv_root {
                let versions_dir = dir.join("versions");
                for ver in probe.read_dir_names(&versions_dir) {
                    let bin = versions_dir.join(&ver).join("bin").join("python3");
                    if probe.is_executable(&bin) {
                        candidates.push(RuntimeCandidate {
                            resolved_path: probe.canonicalize(&bin),
                            path: bin,
                            version: Some(ver),
                            manager: RuntimeManager::Pyenv,
                            is_shim: false,
                            active: false,
                        });
                    }
                }
            }
        }
        "rustc" => {
            // RUSTUP: $RUSTUP_HOME/toolchains/<toolchain>/bin/rustc
            let rustup_home = probe
                .env_var("RUSTUP_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".rustup")));
            if let Some(dir) = rustup_home {
                let toolchains_dir = dir.join("toolchains");
                for tc in probe.read_dir_names(&toolchains_dir) {
                    let bin = toolchains_dir.join(&tc).join("bin").join("rustc");
                    if probe.is_executable(&bin) {
                        candidates.push(RuntimeCandidate {
                            resolved_path: probe.canonicalize(&bin),
                            path: bin,
                            version: Some(tc),
                            manager: RuntimeManager::Rustup,
                            is_shim: false,
                            active: false,
                        });
                    }
                }
            }
        }
        _ => {}
    }

    candidates
}

fn detect_runtime_with(
    probe: &dyn HostProbe,
    runner: &dyn CommandRunner,
    path_entries: &[PathBuf],
    name: &str,
    command: &str,
) -> DetectedRuntime {
    let active_path = resolve_command_on_path(probe, path_entries, command);

    let raw_version_output = active_path.as_ref().and_then(|path| {
        let program = path.to_string_lossy();
        runner
            .run(program.as_ref(), &["--version"])
            .filter(|out| out.success)
            .map(|out| {
                let text = if out.stdout.trim().is_empty() {
                    out.stderr
                } else {
                    out.stdout
                };
                text.trim().to_string()
            })
    });

    let active = active_path.as_ref().map(|path| {
        let resolved = probe.canonicalize(path);
        let (manager, is_shim) = infer_manager_and_shim(path, resolved.as_deref());
        RuntimeCandidate {
            path: path.clone(),
            resolved_path: resolved,
            version: raw_version_output.clone(),
            manager,
            is_shim,
            active: true,
        }
    });

    let mut candidates = Vec::new();
    if let Some(active_candidate) = &active {
        candidates.push(active_candidate.clone());
    }

    for extra in probe_manager_candidates(probe, command) {
        let already_present = candidates.iter().any(|c| {
            c.path == extra.path
                || (c.resolved_path.is_some() && c.resolved_path == extra.resolved_path)
        });
        if !already_present {
            candidates.push(extra);
        }
    }

    // Also check if another binary with the same command appears later in PATH
    for dir in path_entries {
        let path = dir.join(command);
        if probe.is_executable(&path) {
            let resolved = probe.canonicalize(&path);
            let already_present = candidates.iter().any(|c| c.path == path);
            if !already_present {
                let (manager, is_shim) = infer_manager_and_shim(&path, resolved.as_deref());
                candidates.push(RuntimeCandidate {
                    path,
                    resolved_path: resolved,
                    version: None,
                    manager,
                    is_shim,
                    active: false,
                });
            }
        }
    }

    let shadowed = active.as_ref().is_some_and(|a| {
        a.is_shim || candidates.len() > 1
    });

    DetectedRuntime {
        name: name.to_string(),
        command: command.to_string(),
        active,
        candidates,
        shadowed,
        raw_version_output,
    }
}

fn detect_package_managers(
    probe: &dyn HostProbe,
    path_entries: &[PathBuf],
) -> Vec<PackageManagerInfo> {
    let specs = [
        ("apt-get", "system"),
        ("dpkg-query", "system"),
        ("pacman", "system"),
        ("dnf", "system"),
        ("rpm", "system"),
        ("nix", "system"),
        ("npm", "language"),
        ("pnpm", "language"),
        ("yarn", "language"),
        ("cargo", "language"),
        ("uv", "language"),
        ("pip3", "language"),
    ];

    let mut found = Vec::new();
    for (name, kind) in specs {
        if let Some(path) = resolve_command_on_path(probe, path_entries, name) {
            found.push(PackageManagerInfo {
                name: name.to_string(),
                kind: kind.to_string(),
                path,
            });
        }
    }
    found
}

pub fn is_valid_system_identifier(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'@' | b'-')
        })
}

pub fn check_system_package(
    distro_family: &str,
    package: &str,
    runner: &dyn CommandRunner,
) -> SystemPackageStatus {
    if !is_valid_system_identifier(package) {
        return SystemPackageStatus::Unverified;
    }
    match distro_family {
        "debian" => match runner.run("dpkg-query", &["-W", "-f=${Status}\\t${Version}", package]) {
            Some(out) if out.success && out.stdout.contains("install ok installed") => {
                let version = out
                    .stdout
                    .split('\t')
                    .nth(1)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                SystemPackageStatus::Installed { version }
            }
            Some(out) if !out.success => SystemPackageStatus::Missing,
            _ => SystemPackageStatus::Unverified,
        },
        "arch" => match runner.run("pacman", &["-Q", package]) {
            Some(out) if out.success => {
                let version = out
                    .stdout
                    .split_whitespace()
                    .nth(1)
                    .map(str::to_string);
                SystemPackageStatus::Installed { version }
            }
            Some(out) if !out.success => SystemPackageStatus::Missing,
            _ => SystemPackageStatus::Unverified,
        },
        "fedora" | "suse" => match runner.run("rpm", &["-q", package]) {
            Some(out) if out.success => {
                let version = Some(out.stdout.trim().to_string()).filter(|s| !s.is_empty());
                SystemPackageStatus::Installed { version }
            }
            Some(out) if !out.success => SystemPackageStatus::Missing,
            _ => SystemPackageStatus::Unverified,
        },
        _ => SystemPackageStatus::Unverified,
    }
}

pub fn check_systemd_service(service: &str, runner: &dyn CommandRunner) -> ServiceStatus {
    if !is_valid_system_identifier(service) {
        return ServiceStatus::Unverified;
    }
    match runner.run("systemctl", &["is-active", service]) {
        Some(out) if out.success && out.stdout.trim() == "active" => ServiceStatus::Active,
        Some(_) => ServiceStatus::Inactive,
        None => ServiceStatus::Unverified,
    }
}

pub fn inspect_host(probe: &dyn HostProbe, runner: &dyn CommandRunner) -> HostProfile {
    let os_release = probe
        .read_file(Path::new("/etc/os-release"))
        .unwrap_or_default();
    let kernel = runner
        .run("uname", &["-r"])
        .filter(|out| out.success)
        .map(|out| out.stdout.trim().to_string())
        .filter(|s| !s.is_empty());

    let os = parse_os_release(&os_release, probe.arch(), kernel);
    let path_entries = split_path_env(probe.path_env().as_deref());

    let mut runtimes = BTreeMap::new();
    for (name, command) in [
        ("Node.js", "node"),
        ("Python", "python3"),
        ("Rust", "rustc"),
        ("Yarn", "yarn"),
    ] {
        let detected = detect_runtime_with(probe, runner, &path_entries, name, command);
        runtimes.insert(command.to_string(), detected);
    }

    let package_managers = detect_package_managers(probe, &path_entries);
    let build_tools = detect_build_tools(probe, runner, &path_entries);

    HostProfile {
        os,
        path_entries,
        runtimes,
        package_managers,
        system_packages: BTreeMap::new(),
        services: BTreeMap::new(),
        build_tools,
    }
}

fn detect_build_tools(
    probe: &dyn HostProbe,
    runner: &dyn CommandRunner,
    path_entries: &[PathBuf],
) -> BTreeMap<String, crate::model::BuildToolInfo> {
    let mut build_tools = BTreeMap::new();
    for command in ["cc", "make", "pkg-config"] {
        let resolved_path = resolve_command_on_path(probe, path_entries, command);
        let version = resolved_path.as_ref().and_then(|path| {
            let cmd = path.to_string_lossy();
            runner
                .run(&cmd, &["--version"])
                .filter(|out| out.success)
                .and_then(|out| {
                    let raw = if out.stdout.trim().is_empty() {
                        out.stderr
                    } else {
                        out.stdout
                    };
                    raw.lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .map(ToString::to_string)
                })
        });
        build_tools.insert(
            command.to_string(),
            crate::model::BuildToolInfo {
                command: command.to_string(),
                resolved_path,
                version,
            },
        );
    }
    build_tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    struct MockHostProbe {
        files: HashMap<PathBuf, String>,
        env: HashMap<String, String>,
        executables: HashSet<PathBuf>,
        canonical: HashMap<PathBuf, PathBuf>,
        dirs: HashMap<PathBuf, Vec<String>>,
        arch: String,
    }

    impl MockHostProbe {
        fn new() -> Self {
            Self {
                files: HashMap::new(),
                env: HashMap::new(),
                executables: HashSet::new(),
                canonical: HashMap::new(),
                dirs: HashMap::new(),
                arch: "x86_64".to_string(),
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
            self.canonical.get(path).cloned().or_else(|| Some(path.to_path_buf()))
        }

        fn read_dir_names(&self, path: &Path) -> Vec<String> {
            self.dirs.get(path).cloned().unwrap_or_default()
        }

        fn arch(&self) -> &str {
            &self.arch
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

    #[test]
    fn parses_ubuntu_os_release() {
        let raw = r#"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
ID_LIKE=debian
"#;
        let info = parse_os_release(raw, "x86_64", Some("6.8.0-generic".to_string()));
        assert_eq!(info.id.as_deref(), Some("ubuntu"));
        assert_eq!(info.version_id.as_deref(), Some("24.04"));
        assert_eq!(info.distro_family, "debian");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.kernel.as_deref(), Some("6.8.0-generic"));
    }

    #[test]
    fn parses_arch_and_fedora_os_release() {
        let arch = parse_os_release("ID=arch\nNAME=\"Arch Linux\"\n", "x86_64", None);
        assert_eq!(arch.distro_family, "arch");

        let fedora = parse_os_release("ID=fedora\nVERSION_ID=41\n", "aarch64", None);
        assert_eq!(fedora.distro_family, "fedora");
        assert_eq!(fedora.arch, "aarch64");
    }

    #[test]
    fn detects_shadowed_runtime_and_nvm_candidates() {
        let mut probe = MockHostProbe::new();
        probe.files.insert(
            PathBuf::from("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian\n".to_string(),
        );
        probe.env.insert(
            "PATH".to_string(),
            "/home/dev/.nvm/versions/node/v24.0.0/bin:/usr/bin".to_string(),
        );
        probe
            .env
            .insert("NVM_DIR".to_string(), "/home/dev/.nvm".to_string());

        let nvm_v24 = PathBuf::from("/home/dev/.nvm/versions/node/v24.0.0/bin/node");
        let nvm_v22 = PathBuf::from("/home/dev/.nvm/versions/node/v22.11.0/bin/node");
        let sys_node = PathBuf::from("/usr/bin/node");

        probe.executables.insert(nvm_v24.clone());
        probe.executables.insert(nvm_v22.clone());
        probe.executables.insert(sys_node.clone());
        probe.executables.insert(PathBuf::from("/usr/bin/apt-get"));

        probe.dirs.insert(
            PathBuf::from("/home/dev/.nvm/versions/node"),
            vec!["v22.11.0".to_string(), "v24.0.0".to_string()],
        );

        let mut runner = MockCommandRunner::new();
        runner.set("uname", &["-r"], "6.8.0\n");
        runner.set(
            "/home/dev/.nvm/versions/node/v24.0.0/bin/node",
            &["--version"],
            "v24.0.0\n",
        );

        let host = inspect_host(&probe, &runner);
        assert_eq!(host.os.distro_family, "debian");

        let node = host.runtimes.get("node").unwrap();
        assert_eq!(node.raw_version_output.as_deref(), Some("v24.0.0"));
        assert!(node.shadowed);
        assert_eq!(node.candidates.len(), 3);
        let active = node.active.as_ref().unwrap();
        assert_eq!(active.manager, RuntimeManager::Nvm);
        assert_eq!(active.path, nvm_v24);
        assert!(!active.is_shim);

        assert!(host.package_managers.iter().any(|pm| pm.name == "apt-get"));
    }

    #[test]
    fn detects_pyenv_shim_as_shadowed() {
        let mut probe = MockHostProbe::new();
        probe
            .env
            .insert("PATH".to_string(), "/home/dev/.pyenv/shims:/usr/bin".to_string());
        let shim = PathBuf::from("/home/dev/.pyenv/shims/python3");
        probe.executables.insert(shim.clone());

        let mut runner = MockCommandRunner::new();
        runner.set(
            "/home/dev/.pyenv/shims/python3",
            &["--version"],
            "Python 3.13.1\n",
        );

        let host = inspect_host(&probe, &runner);
        let py = host.runtimes.get("python3").unwrap();
        assert!(py.shadowed);
        let active = py.active.as_ref().unwrap();
        assert_eq!(active.manager, RuntimeManager::Pyenv);
        assert!(active.is_shim);
    }

    #[test]
    fn missing_binary_on_path_does_not_report_version() {
        let probe = MockHostProbe::new();
        let mut runner = MockCommandRunner::new();
        // Even if runner has "node" registered, empty PATH must yield None
        runner.set("node", &["--version"], "v24.0.0\n");

        let host = inspect_host(&probe, &runner);
        let node = host.runtimes.get("node").unwrap();
        assert!(node.active.is_none());
        assert!(node.raw_version_output.is_none());
    }

    #[test]
    fn enumerates_fnm_mise_and_rustup_install_roots() {
        let mut probe = MockHostProbe::new();
        probe
            .env
            .insert("FNM_DIR".to_string(), "/home/dev/.local/share/fnm".to_string());
        probe.env.insert(
            "MISE_DATA_DIR".to_string(),
            "/home/dev/.local/share/mise".to_string(),
        );
        probe
            .env
            .insert("RUSTUP_HOME".to_string(), "/home/dev/.rustup".to_string());

        probe.dirs.insert(
            PathBuf::from("/home/dev/.local/share/fnm/node-versions"),
            vec!["v22.14.0".to_string()],
        );
        probe.executables.insert(PathBuf::from(
            "/home/dev/.local/share/fnm/node-versions/v22.14.0/installation/bin/node",
        ));

        probe.dirs.insert(
            PathBuf::from("/home/dev/.local/share/mise/installs/node"),
            vec!["20.18.0".to_string()],
        );
        probe.executables.insert(PathBuf::from(
            "/home/dev/.local/share/mise/installs/node/20.18.0/bin/node",
        ));

        probe.dirs.insert(
            PathBuf::from("/home/dev/.rustup/toolchains"),
            vec!["stable-x86_64-unknown-linux-gnu".to_string()],
        );
        probe.executables.insert(PathBuf::from(
            "/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc",
        ));

        let runner = MockCommandRunner::new();
        let host = inspect_host(&probe, &runner);

        let node = host.runtimes.get("node").unwrap();
        assert!(node.candidates.iter().any(|c| c.manager == RuntimeManager::Fnm));
        assert!(node.candidates.iter().any(|c| c.manager == RuntimeManager::Mise));

        let rustc = host.runtimes.get("rustc").unwrap();
        assert!(rustc
            .candidates
            .iter()
            .any(|c| c.manager == RuntimeManager::Rustup));
    }

    #[test]
    fn checks_system_packages_and_systemd_services() {
        let mut runner = MockCommandRunner::new();
        runner.set(
            "dpkg-query",
            &["-W", "-f=${Status}\\t${Version}", "libssl-dev"],
            "install ok installed\t3.0.13-0ubuntu3\n",
        );
        runner.responses.insert(
            ("pacman".to_string(), vec!["-Q".to_string(), "openssl".to_string()]),
            CommandOutput {
                success: false,
                exit_code: Some(1),
                stdout: String::new(),
                stderr: "error: package 'openssl' was not found".to_string(),
            },
        );
        runner.set("rpm", &["-q", "openssl-devel"], "openssl-devel-3.2.2-1.fc41\n");
        runner.set("systemctl", &["is-active", "docker"], "active\n");

        assert_eq!(
            check_system_package("debian", "libssl-dev", &runner),
            SystemPackageStatus::Installed {
                version: Some("3.0.13-0ubuntu3".to_string())
            }
        );
        assert_eq!(
            check_system_package("arch", "openssl", &runner),
            SystemPackageStatus::Missing
        );
        assert_eq!(
            check_system_package("fedora", "openssl-devel", &runner),
            SystemPackageStatus::Installed {
                version: Some("openssl-devel-3.2.2-1.fc41".to_string())
            }
        );
        assert_eq!(
            check_systemd_service("docker", &runner),
            ServiceStatus::Active
        );
    }

    #[test]
    fn inspect_host_records_present_and_missing_build_tools() {
        let mut probe_with_cc = MockHostProbe::new();
        probe_with_cc
            .env
            .insert("PATH".to_string(), "/usr/bin".to_string());
        probe_with_cc
            .executables
            .insert(PathBuf::from("/usr/bin/cc"));

        let mut runner = MockCommandRunner::new();
        runner.set("/usr/bin/cc", &["--version"], "cc (Ubuntu 13.2.0) 13.2.0\n");

        let host_with_cc = inspect_host(&probe_with_cc, &runner);
        let cc_info = host_with_cc
            .build_tools
            .get("cc")
            .expect("cc entry should be present");
        assert_eq!(cc_info.resolved_path, Some(PathBuf::from("/usr/bin/cc")));
        assert_eq!(
            cc_info.version.as_deref(),
            Some("cc (Ubuntu 13.2.0) 13.2.0")
        );

        let mut probe_without_cc = MockHostProbe::new();
        probe_without_cc
            .env
            .insert("PATH".to_string(), "/usr/bin".to_string());
        let host_without_cc = inspect_host(&probe_without_cc, &MockCommandRunner::new());
        let cc_missing = host_without_cc
            .build_tools
            .get("cc")
            .expect("cc entry should be present even when missing");
        assert_eq!(cc_missing.resolved_path, None);
        assert_eq!(cc_missing.version, None);
    }
}
