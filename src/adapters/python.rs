use crate::model::{
    Confidence, Discrepancy, DiscrepancyKind, Ecosystem, Evidence, ForgeConfig,
    PythonProjectInspection, Requirement, Severity,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Default)]
struct PyProjectToml {
    project: Option<PyProjectSection>,
    tool: Option<PyToolSection>,
}

#[derive(Debug, Deserialize, Default)]
struct PyProjectSection {
    name: Option<String>,
    #[serde(rename = "requires-python")]
    requires_python: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct PyToolSection {
    poetry: Option<PyPoetrySection>,
}

#[derive(Debug, Deserialize, Default)]
struct PyPoetrySection {
    name: Option<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, toml::Value>,
}

fn parse_numeric_tuple(raw: &str) -> Option<Vec<u32>> {
    let start = raw.find(|c: char| c.is_ascii_digit())?;
    let numeric: String = raw[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if numeric.is_empty() {
        return None;
    }
    numeric
        .trim_end_matches('.')
        .split('.')
        .map(|p| p.parse::<u32>().ok())
        .collect()
}

fn cmp_versions(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    std::cmp::Ordering::Equal
}

fn matches_single_pep440(clause: &str, detected: &[u32]) -> Option<bool> {
    let c = clause.trim();
    if c.is_empty() {
        return Some(true);
    }

    let (op, ver_str) = if let Some(rest) = c.strip_prefix(">=") {
        (">=", rest.trim())
    } else if let Some(rest) = c.strip_prefix("<=") {
        ("<=", rest.trim())
    } else if let Some(rest) = c.strip_prefix("==") {
        ("==", rest.trim())
    } else if let Some(rest) = c.strip_prefix("!=") {
        ("!=", rest.trim())
    } else if let Some(rest) = c.strip_prefix("~=") {
        ("~=", rest.trim())
    } else if let Some(rest) = c.strip_prefix('>') {
        (">", rest.trim())
    } else if let Some(rest) = c.strip_prefix('<') {
        ("<", rest.trim())
    } else {
        // Plain prefix like "3.13" or "3.13.1"
        let req_parts = parse_numeric_tuple(c)?;
        if detected.len() < req_parts.len() {
            return None;
        }
        return Some(
            req_parts
                .iter()
                .zip(detected.iter())
                .all(|(r, d)| r == d),
        );
    };

    let wildcard = ver_str.ends_with(".*");
    let clean_ver = ver_str.trim_end_matches(".*");
    let req_parts = parse_numeric_tuple(clean_ver)?;

    match op {
        ">=" => Some(cmp_versions(detected, &req_parts) != std::cmp::Ordering::Less),
        "<=" => Some(cmp_versions(detected, &req_parts) != std::cmp::Ordering::Greater),
        ">" => Some(cmp_versions(detected, &req_parts) == std::cmp::Ordering::Greater),
        "<" => Some(cmp_versions(detected, &req_parts) == std::cmp::Ordering::Less),
        "==" => {
            if wildcard {
                Some(
                    detected.len() >= req_parts.len()
                        && req_parts.iter().zip(detected.iter()).all(|(r, d)| r == d),
                )
            } else {
                Some(cmp_versions(detected, &req_parts) == std::cmp::Ordering::Equal)
            }
        }
        "!=" => {
            if wildcard {
                Some(
                    !(detected.len() >= req_parts.len()
                        && req_parts.iter().zip(detected.iter()).all(|(r, d)| r == d)),
                )
            } else {
                Some(cmp_versions(detected, &req_parts) != std::cmp::Ordering::Equal)
            }
        }
        "~=" => {
            if req_parts.len() < 2 {
                return None;
            }
            let lower_ok = cmp_versions(detected, &req_parts) != std::cmp::Ordering::Less;
            let prefix_len = req_parts.len() - 1;
            let prefix_ok = detected.len() >= prefix_len
                && req_parts[..prefix_len]
                    .iter()
                    .zip(detected.iter())
                    .all(|(r, d)| r == d);
            Some(lower_ok && prefix_ok)
        }
        _ => None,
    }
}

pub fn check_python_compatibility(required: &str, detected: &str) -> &'static str {
    let Some(det_parts) = parse_numeric_tuple(detected) else {
        return "UNVERIFIED";
    };

    let clauses: Vec<&str> = required.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if clauses.is_empty() {
        return "UNVERIFIED";
    }

    for clause in clauses {
        match matches_single_pep440(clause, &det_parts) {
            Some(true) => continue,
            Some(false) => return "MISMATCH",
            None => return "UNVERIFIED",
        }
    }

    "COMPATIBLE"
}

fn find_venv(project_dir: &Path) -> Option<PathBuf> {
    for candidate in [".venv", "venv"] {
        let dir = project_dir.join(candidate);
        if dir.is_dir() && (dir.join("pyvenv.cfg").is_file() || dir.join("bin/python3").is_file()) {
            return Some(dir);
        }
    }
    None
}

pub fn inspect_python_project(
    project_dir: &Path,
) -> Result<Option<PythonProjectInspection>, Box<dyn std::error::Error>> {
    let pyproject_path = project_dir.join("pyproject.toml");
    let requirements_path = project_dir.join("requirements.txt");
    let py_version_path = project_dir.join(".python-version");
    let uv_lock = project_dir.join("uv.lock");
    let poetry_lock = project_dir.join("poetry.lock");

    if !pyproject_path.is_file()
        && !requirements_path.is_file()
        && !py_version_path.is_file()
    {
        return Ok(None);
    }

    let mut project_name = None;
    let mut requires_python = None;
    let mut dependencies = Vec::new();

    if pyproject_path.is_file() {
        let raw = fs::read_to_string(&pyproject_path)?;
        let parsed: PyProjectToml = toml::from_str(&raw)?;
        if let Some(proj) = parsed.project {
            project_name = proj.name;
            requires_python = proj.requires_python;
            dependencies.extend(proj.dependencies);
        }
        if let Some(poetry) = parsed.tool.and_then(|t| t.poetry) {
            if project_name.is_none() {
                project_name = poetry.name;
            }
            for (k, v) in poetry.dependencies {
                if k == "python" {
                    if requires_python.is_none()
                        && let Some(s) = v.as_str()
                    {
                        requires_python = Some(s.to_string());
                    }
                } else {
                    let spec = v.as_str().unwrap_or("*");
                    dependencies.push(format!("{k} {spec}"));
                }
            }
        }
    }

    if requirements_path.is_file() {
        let raw = fs::read_to_string(&requirements_path)?;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
                continue;
            }
            dependencies.push(trimmed.to_string());
        }
    }

    let python_version_file = if py_version_path.is_file() {
        fs::read_to_string(&py_version_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let lockfile = if uv_lock.is_file() {
        Some("uv.lock".to_string())
    } else if poetry_lock.is_file() {
        Some("poetry.lock".to_string())
    } else {
        None
    };

    let venv_path = find_venv(project_dir);
    let venv_found = venv_path.is_some();

    Ok(Some(PythonProjectInspection {
        project_name,
        requires_python,
        python_version_file,
        lockfile,
        venv_found,
        venv_path,
        dependencies,
    }))
}

pub fn collect_python_requirements_and_discrepancies(
    py: &PythonProjectInspection,
    config: &ForgeConfig,
    requirements: &mut Vec<Requirement>,
    discrepancies: &mut Vec<Discrepancy>,
) -> Option<String> {
    let effective = py
        .requires_python
        .clone()
        .or_else(|| py.python_version_file.clone())
        .or_else(|| config.runtimes.python.clone());

    if let Some(req_py) = &py.requires_python {
        requirements.push(Requirement {
            id: "runtime:python".to_string(),
            ecosystem: Ecosystem::Python,
            constraint: req_py.clone(),
            origin: "pyproject.toml#requires-python".to_string(),
        });

        if let Some(pv) = &py.python_version_file
            && check_python_compatibility(req_py, pv) == "MISMATCH"
        {
            discrepancies.push(Discrepancy {
                requirement_id: "runtime:python".to_string(),
                severity: Severity::Warning,
                kind: DiscrepancyKind::Conflict,
                message: format!(
                    "Conflicting Python declarations: pyproject.toml ({req_py}) vs .python-version ({pv})"
                ),
                evidence: vec![
                    Evidence {
                        source: "pyproject.toml#requires-python".to_string(),
                        observed_value: Some(req_py.clone()),
                        confidence: Confidence::Verified,
                    },
                    Evidence {
                        source: ".python-version".to_string(),
                        observed_value: Some(pv.clone()),
                        confidence: Confidence::Verified,
                    },
                ],
            });
        }

        if let Some(forge_py) = &config.runtimes.python
            && forge_py != req_py
        {
            discrepancies.push(Discrepancy {
                requirement_id: "runtime:python".to_string(),
                severity: Severity::Warning,
                kind: DiscrepancyKind::Conflict,
                message: format!(
                    "Conflicting Python declarations: pyproject.toml ({req_py}) vs forge.toml#runtimes.python ({forge_py})"
                ),
                evidence: vec![
                    Evidence {
                        source: "pyproject.toml#requires-python".to_string(),
                        observed_value: Some(req_py.clone()),
                        confidence: Confidence::Verified,
                    },
                    Evidence {
                        source: "forge.toml#runtimes.python".to_string(),
                        observed_value: Some(forge_py.clone()),
                        confidence: Confidence::Verified,
                    },
                ],
            });
        }
    } else if let Some(pv) = &py.python_version_file {
        requirements.push(Requirement {
            id: "runtime:python".to_string(),
            ecosystem: Ecosystem::Python,
            constraint: pv.clone(),
            origin: ".python-version".to_string(),
        });
    } else if let Some(forge_py) = &config.runtimes.python {
        requirements.push(Requirement {
            id: "runtime:python".to_string(),
            ecosystem: Ecosystem::Python,
            constraint: forge_py.clone(),
            origin: "forge.toml#runtimes.python".to_string(),
        });
    }

    for dep in &py.dependencies {
        let name = dep
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .next()
            .unwrap_or(dep)
            .to_string();
        requirements.push(Requirement {
            id: format!("pypi:{name}"),
            ecosystem: Ecosystem::Python,
            constraint: dep.clone(),
            origin: "python-manifest".to_string(),
        });
    }

    if !py.dependencies.is_empty() && !py.venv_found {
        discrepancies.push(Discrepancy {
            requirement_id: "python:venv".to_string(),
            severity: Severity::Warning,
            kind: DiscrepancyKind::Missing,
            message: "Python dependencies declared but no .venv/venv found".to_string(),
            evidence: vec![Evidence {
                source: ".venv".to_string(),
                observed_value: None,
                confidence: Confidence::Verified,
            }],
        });
    }

    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            static C: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "forge-py-test-{}-{}",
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
    fn checks_pep440_and_prefix_specifiers() {
        assert_eq!(check_python_compatibility(">=3.11,<3.14", "Python 3.13.1"), "COMPATIBLE");
        assert_eq!(check_python_compatibility(">=3.11,<3.14", "Python 3.14.0"), "MISMATCH");
        assert_eq!(check_python_compatibility("~=3.12.0", "Python 3.12.5"), "COMPATIBLE");
        assert_eq!(check_python_compatibility("~=3.12.0", "Python 3.13.0"), "MISMATCH");
        assert_eq!(check_python_compatibility("3.13", "Python 3.13.2"), "COMPATIBLE");
        assert_eq!(check_python_compatibility("3.13", "Python 3.14.10"), "MISMATCH");
    }

    #[test]
    fn inspects_pyproject_and_venv() {
        let dir = TempDir::new();
        fs::write(
            dir.0.join("pyproject.toml"),
            "[project]\nname = \"py-app\"\nrequires-python = \">=3.12\"\ndependencies = [\"fastapi>=0.110\"]\n",
        )
        .unwrap();
        fs::write(dir.0.join(".python-version"), "3.11.0\n").unwrap();

        let py = inspect_python_project(&dir.0).unwrap().unwrap();
        assert_eq!(py.project_name.as_deref(), Some("py-app"));
        assert!(!py.venv_found);

        let cfg = ForgeConfig {
            project: crate::model::ProjectConfig {
                name: "py-app".into(),
            },
            runtimes: Default::default(),
            system: Default::default(),
        };
        let mut reqs = Vec::new();
        let mut discs = Vec::new();
        collect_python_requirements_and_discrepancies(&py, &cfg, &mut reqs, &mut discs);
        assert!(discs.iter().any(|d| d.kind == DiscrepancyKind::Conflict));
        assert!(discs.iter().any(|d| d.requirement_id == "python:venv"));
    }
}
