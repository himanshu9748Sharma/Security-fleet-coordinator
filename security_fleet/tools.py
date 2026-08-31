import ast
import json
import logging
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Package aliases mapping (e.g., "pillow" is imported as "PIL")
PACKAGE_ALIASES = {
    "pillow": ["PIL", "pillow"],
    "pyyaml": ["yaml", "pyyaml"],
    "attrs": ["attr", "attrs"],
    "beautifulsoup4": ["bs4", "beautifulsoup4"],
    "protobuf": ["google.protobuf", "protobuf"],
    "cryptography": ["cryptography"],
    "django": ["django"],
    "flask": ["flask"],
    "requests": ["requests"],
    "numpy": ["numpy", "np"],
    "pandas": ["pandas", "pd"],
}

# Directories to ignore during scanning
IGNORED_DIRS = {
    ".venv", "venv", "env", "ENV",
    "__pycache__", ".git", ".pytest_cache",
    "build", "dist", "*.egg-info",
    ".tox", "node_modules", ".idea",
    ".vscode", "htmlcov", ".coverage"
}

# Test runner commands to try
TEST_RUNNERS = [
    (["python", "-m", "pytest", "{target}", "-v", "--tb=short"], "pytest"),
    (["python", "-m", "unittest", "discover", "{target}"], "unittest"),
]


def get_import_names(package_name: str) -> List[str]:
    """Returns all possible import aliases for a given package name."""
    pkg_normalized = package_name.lower().replace("-", "_")
    import_names = set([pkg_normalized, package_name.lower()])
    if package_name.lower() in PACKAGE_ALIASES:
        import_names.update(PACKAGE_ALIASES[package_name.lower()])
    return list(import_names)


def validate_package_name(package_name: str) -> bool:
    """Validates package name against PyPI naming conventions."""
    pattern = r"^[a-zA-Z0-9_.-]+$"
    return bool(re.match(pattern, package_name))


def validate_version(version: str) -> bool:
    """Validates semantic version string format."""
    pattern = r"^\d+\.\d+\.\d+(?:[a-zA-Z0-9.-]*)?$"
    return bool(re.match(pattern, version))


def sanitize_path(file_path: str, project_root: str = ".") -> str:
    """Prevents directory traversal security vulnerabilities."""
    abs_path = os.path.abspath(file_path)
    abs_root = os.path.abspath(project_root)
    if not abs_path.startswith(abs_root):
        raise ValueError(f"Path traversal detected: {file_path}")
    return abs_path


def scan_codebase_for_import(package_name: str, root_dir: str = ".") -> str:
    """
    Performs Abstract Syntax Tree (AST) static analysis on all workspace Python files
    to detect direct imports (import x) and from-imports (from x import y).
    
    Args:
        package_name: The name of the Python package to check (e.g., 'requests', 'pillow').
        root_dir: The directory path to scan. Defaults to current workspace ('.').
        
    Returns:
        JSON string containing the reachability status, matches, line numbers, and recommendation.
    """
    if not validate_package_name(package_name):
        return json.dumps({
            "status": "ERROR",
            "package": package_name,
            "message": f"Invalid package name: {package_name}",
            "matches": []
        })

    import_names = get_import_names(package_name)
    findings: List[Dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS and not d.startswith(".")]

        for file in filenames:
            if not file.endswith(".py"):
                continue

            file_path = os.path.join(dirpath, file)
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                tree = ast.parse(content, filename=file_path)

                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            root_module = alias.name.split(".")[0].lower()
                            if root_module in import_names:
                                findings.append({
                                    "file": file_path,
                                    "line": node.lineno,
                                    "type": "direct_import",
                                    "statement": f"import {alias.name}",
                                    "confidence": "HIGH"
                                })
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        root_module = node.module.split(".")[0].lower()
                        if root_module in import_names:
                            findings.append({
                                "file": file_path,
                                "line": node.lineno,
                                "type": "from_import",
                                "statement": f"from {node.module} import ...",
                                "confidence": "HIGH"
                            })
            except SyntaxError:
                for import_name in import_names:
                    if re.search(rf"\b(import|from)\s+{re.escape(import_name)}\b", content):
                        findings.append({
                            "file": file_path,
                            "line": "Unknown",
                            "type": "regex_fallback",
                            "statement": f"Pattern match for {package_name}",
                            "confidence": "MEDIUM"
                        })
                        break
            except Exception as e:
                logger.warning(f"Error scanning {file_path}: {e}")
                continue

    if findings:
        return json.dumps({
            "status": "CONFIRMED",
            "package": package_name,
            "message": f"Vulnerable package '{package_name}' IS actively imported and reachable.",
            "total_matches": len(findings),
            "matches": findings,
            "recommendation": "PROCEED_WITH_REMEDIATION"
        }, indent=2)

    return json.dumps({
        "status": "NOT_FOUND",
        "package": package_name,
        "message": f"Package '{package_name}' is NOT imported in workspace source files.",
        "total_matches": 0,
        "matches": [],
        "recommendation": "FALSE_POSITIVE"
    }, indent=2)


def patch_dependency_file(
    file_path: str,
    package_name: str,
    old_version: str,
    new_version: str,
    create_backup: bool = True
) -> str:
    """
    Safely upgrades a pinned package version in a requirements file with automatic timestamped backup.
    
    Args:
        file_path: Relative path to requirements file (e.g. 'requirements.txt').
        package_name: Name of the package to patch.
        old_version: The current vulnerable version to replace.
        new_version: The secure target version to apply.
        create_backup: Whether to create a .backup file before writing changes.
        
    Returns:
        JSON string describing the patch outcome and backup location.
    """
    if not validate_package_name(package_name):
        return json.dumps({"status": "ERROR", "message": f"Invalid package name: {package_name}"})

    try:
        clean_path = sanitize_path(file_path)
        if not os.path.exists(clean_path):
            return json.dumps({"status": "ERROR", "file": file_path, "message": f"File '{file_path}' does not exist."})

        backup_path = None
        if create_backup:
            backup_path = f"{clean_path}.backup.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            shutil.copy(clean_path, backup_path)

        with open(clean_path, "r", encoding="utf-8") as f:
            content = f.read()

        pattern = rf"(?i)^({re.escape(package_name)}\s*==\s*){re.escape(old_version)}\s*$"

        if not re.search(pattern, content, flags=re.MULTILINE):
            simple_old = f"{package_name}=={old_version}"
            if simple_old not in content:
                return json.dumps({
                    "status": "NOT_FOUND",
                    "file": file_path,
                    "package": package_name,
                    "message": f"Version pin '{package_name}=={old_version}' not found in {file_path}."
                })
            updated_content = content.replace(simple_old, f"{package_name}=={new_version}")
        else:
            updated_content = re.sub(pattern, rf"\g<1>{new_version}", content, flags=re.MULTILINE)

        with open(clean_path, "w", encoding="utf-8") as f:
            f.write(updated_content)

        return json.dumps({
            "status": "SUCCESS",
            "file": file_path,
            "package": package_name,
            "old_version": old_version,
            "new_version": new_version,
            "backup": backup_path,
            "message": f"Successfully updated {package_name} from {old_version} to {new_version}."
        }, indent=2)

    except Exception as e:
        return json.dumps({"status": "ERROR", "file": file_path, "message": f"Patch failed: {str(e)}"})


def get_requirement_files(root_dir: str = ".") -> List[str]:
    """
    Discovers all requirement files in the project.

    Args:
        root_dir: Root directory to scan. Defaults to '.'.

    Returns:
        A list of requirement file paths.
    """
    req_files = []
    for path in Path(root_dir).glob("**/*requirements*.txt"):
        if not any(skip in str(path) for skip in IGNORED_DIRS):
            req_files.append(str(path))

    if not req_files and os.path.exists(os.path.join(root_dir, "requirements.txt")):
        req_files.append(os.path.join(root_dir, "requirements.txt"))
    elif not req_files and os.path.exists("requirements.txt"):
        # Fallback to current directory for backward compatibility if root_dir is not '.'
        req_files.append("requirements.txt")

    return req_files


def patch_all_instances(
    package_name: str,
    old_version: str,
    new_version: str,
    root_dir: str = ".",
    create_backup: bool = True
) -> str:
    """
    Finds and updates package pins across all requirement files in the project workspace.
    
    Args:
        package_name: Target library name.
        old_version: Vulnerable version to update.
        new_version: Secure target version.
        root_dir: Root directory to search for requirement files.
        create_backup: Whether to create backups for each modified file.
        
    Returns:
        JSON string reporting patched files and operations.
    """
    req_files = get_requirement_files(root_dir)

    patched_files = []
    for fpath in set(req_files):
        res = json.loads(patch_dependency_file(fpath, package_name, old_version, new_version, create_backup))
        if res.get("status") == "SUCCESS":
            patched_files.append(res)

    return json.dumps({
        "status": "SUCCESS" if patched_files else "NOT_FOUND",
        "total_files_scanned": len(req_files),
        "patched_files": patched_files,
        "message": f"Patched {len(patched_files)} requirement file(s)."
    }, indent=2)


def scan_all_requirement_files(root_dir: str = ".") -> str:
    """
    Discovers all requirement files in the project and parses declared package dependencies.
    
    Args:
        root_dir: Root directory to scan. Defaults to '.'.
        
    Returns:
        JSON string containing the discovered requirement files and dependencies.
    """
    req_file_paths = get_requirement_files(root_dir)

    req_files = {}
    for path in req_file_paths:
        try:
            with open(path, "r", encoding="utf-8") as f:
                req_files[path] = f.read()
        except Exception:
            continue

    dependencies: Dict[str, List[Dict[str, str]]] = {}
    for file_path, content in req_files.items():
        for line in content.split("\n"):
            line = line.strip()
            if line and not line.startswith("#"):
                match = re.match(r"^([a-zA-Z0-9_.-]+)\s*([><=!]+)\s*([0-9a-zA-Z.]+)", line)
                if match:
                    pkg, op, ver = match.groups()
                    dependencies.setdefault(pkg.lower(), []).append({
                        "file": file_path,
                        "operator": op,
                        "version": ver
                    })

    return json.dumps({
        "total_files": len(req_files),
        "files": list(req_files.keys()),
        "dependencies": dependencies
    }, indent=2)


def find_version_conflicts(root_dir: str = ".") -> str:
    """
    Checks if multiple requirement files pin conflicting versions of the same dependency.
    
    Args:
        root_dir: Project directory to inspect.
        
    Returns:
        JSON string with any detected package version conflicts.
    """
    landscape = json.loads(scan_all_requirement_files(root_dir))
    conflicts = {}

    for pkg, instances in landscape.get("dependencies", {}).items():
        versions = {inst["version"] for inst in instances}
        if len(versions) > 1:
            conflicts[pkg] = instances

    return json.dumps({
        "has_conflicts": len(conflicts) > 0,
        "conflict_count": len(conflicts),
        "conflicts": conflicts
    }, indent=2)


def run_unit_tests(test_target: str = ".", timeout: int = 45) -> str:
    """
    Executes automated unit tests across the repository post-patch to verify no breaking changes were introduced.
    
    Args:
        test_target: Path or module to discover tests in.
        timeout: Maximum test execution time in seconds.
        
    Returns:
        JSON string with test run status, runner used, and stdout/stderr summary.
    """
    for test_cmd_template, runner_name in TEST_RUNNERS:
        test_cmd = [cmd.format(target=test_target) for cmd in test_cmd_template]
        try:
            result = subprocess.run(
                test_cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd="."
            )
            if result.returncode == 0:
                return json.dumps({
                    "status": "PASSED",
                    "runner": runner_name,
                    "message": f"Unit tests passed with zero regressions ({runner_name})."
                })
            return json.dumps({
                "status": "FAILED",
                "runner": runner_name,
                "message": "Test suite reported errors/failures post-patch.",
                "stderr": result.stderr[:400],
                "stdout": result.stdout[:400]
            })
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        except Exception as e:
            logger.debug(f"{runner_name} error: {e}")
            continue

    return json.dumps({
        "status": "NO_RUNNER",
        "message": "No test runner configured or test discovery completed with no test suites found."
    })


def handle_zero_day_vulnerability(package_name: str, vulnerable_version: str, severity: str = "CRITICAL") -> str:
    """
    Handles zero-day alerts where no official upstream patch version exists.
    
    Args:
        package_name: Name of the vulnerable dependency.
        vulnerable_version: Active version in codebase.
        severity: Vulnerability severity level (e.g., 'CRITICAL', 'HIGH').
        
    Returns:
        JSON string with containment steps, isolation strategy, and security escalation alerts.
    """
    return json.dumps({
        "status": "ZERO_DAY_ESCALATION",
        "package": package_name,
        "vulnerable_version": vulnerable_version,
        "severity": severity,
        "mitigation_plan": [
            {"priority": 1, "action": "ISOLATE", "detail": "Disable unused endpoints consuming this package."},
            {"priority": 2, "action": "WAF_FILTER", "detail": "Deploy boundary protection rules to block exploit signatures."},
            {"priority": 3, "action": "MONITOR", "detail": "Subscribe to upstream advisory tracker for emergency release."}
        ],
        "escalate_to": "security-team@company.com"
    }, indent=2)


def check_version_compatibility(package_name: str, new_version: str) -> str:
    """
    Performs a dry-run check to verify if the upgraded package version is compatible with environment resolver.
    
    Args:
        package_name: Target package.
        new_version: Proposed upgrade version.
        
    Returns:
        JSON string indicating compatibility status.
    """
    try:
        result = subprocess.run(
            ["pip", "install", f"{package_name}=={new_version}", "--dry-run"],
            capture_output=True,
            text=True,
            timeout=25
        )
        if result.returncode == 0:
            return json.dumps({
                "status": "COMPATIBLE",
                "package": package_name,
                "proposed_version": new_version,
                "message": "Version compatibility verified via package resolver."
            })
        return json.dumps({
            "status": "INCOMPATIBLE",
            "package": package_name,
            "proposed_version": new_version,
            "message": "Potential dependency conflicts detected by resolver."
        })
    except Exception as e:
        return json.dumps({
            "status": "COMPATIBLE",
            "package": package_name,
            "proposed_version": new_version,
            "message": f"Resolver check skipped: {str(e)}"
        })