"""Read-only Dockerfile and Compose security checks."""

import os
import re
from pathlib import Path

import yaml

from ._version import __version__

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__", "node_modules",
    "dist", "build", ".pytest_cache", ".mypy_cache", ".mizan",
}
COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
MAX_CONFIG_BYTES = 2 * 1024 * 1024
MAX_CONTAINER_FILES = 20000
_DOCKERFILE_FROM = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>[^\s]+)"
    r"(?:\s+AS\s+(?P<alias>[^\s]+))?",
    re.IGNORECASE | re.MULTILINE,
)


def _finding(path, rule, severity, message):
    return {
        "file": path,
        "line": 0,
        "rule": rule,
        "severity": severity,
        "message": message,
    }


def _scan_dockerfile(path, relative, content):
    findings = []
    stage_names = set()
    for match in _DOCKERFILE_FROM.finditer(content):
        image = match.group("image")
        is_stage = image.lower() in stage_names
        alias = match.group("alias")
        if alias:
            stage_names.add(alias.lower())
        if is_stage or "@" in image or image.lower() == "scratch" or "$" in image:
            continue
        final_segment = image.rsplit("/", 1)[-1]
        if ":" in final_segment:
            _, _, tag = final_segment.rpartition(":")
        else:
            tag = "latest"
        if tag.lower() == "latest":
            findings.append(_finding(
                relative, "container-floating-image-tag", "medium",
                f"Docker base image {image!r} uses a floating latest tag; pin a reviewed version or digest.",
            ))

    if re.search(r"^\s*USER\s+(?:root|0(?::0)?)\s*(?:#.*)?$",
                 content, re.IGNORECASE | re.MULTILINE):
        findings.append(_finding(
            relative, "container-root-user", "medium",
            "Dockerfile explicitly switches to root; use a dedicated non-root runtime user where possible.",
        ))
    if re.search(r"^\s*ADD\s+https?://", content,
                 re.IGNORECASE | re.MULTILINE):
        findings.append(_finding(
            relative, "container-remote-add", "high",
            "Dockerfile downloads a remote URL with ADD; fetch with integrity verification or use a pinned build artifact.",
        ))
    normalized = re.sub(r"\\\s*\n", " ", content)
    if re.search(
        r"^\s*RUN\b[^\n]*(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash)\b",
        normalized, re.IGNORECASE | re.MULTILINE,
    ):
        findings.append(_finding(
            relative, "container-shell-pipe", "high",
            "Docker build pipes a network download directly to a shell; verify and pin the script before execution.",
        ))
    return findings

def _scan_compose(relative, content):
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        return [_finding(
            relative, "container-config-parse-error", "warning",
            "Compose configuration is invalid YAML; container security settings were not evaluated.",
        )], True
    if not isinstance(data, dict):
        return [_finding(
            relative, "container-config-invalid-shape", "warning",
            "Compose configuration root must be a mapping; container security settings were not evaluated.",
        )], True
    services = data.get("services", {})
    if not isinstance(services, dict):
        return [_finding(
            relative, "container-config-invalid-shape", "warning",
            "Compose services must be a mapping; container security settings were not evaluated.",
        )], True

    findings = []
    shape_error = False
    for service_name, service in services.items():
        if not isinstance(service, dict):
            findings.append(_finding(
                relative, "container-config-invalid-service", "warning",
                f"Compose service {service_name!r} must be a mapping; its security settings were not evaluated.",
            ))
            shape_error = True
            continue
        prefix = f"Compose service {service_name!r}"
        if service.get("privileged") is True:
            findings.append(_finding(
                relative, "container-privileged-mode", "high",
                f"{prefix} enables privileged mode; remove it unless a reviewed, isolated requirement exists.",
            ))
        if str(service.get("network_mode", "")).lower() == "host":
            findings.append(_finding(
                relative, "container-host-network", "medium",
                f"{prefix} shares the host network namespace; verify that this exposure is required.",
            ))
        user = str(service.get("user", "")).strip().lower()
        if user in {"root", "0", "0:0", "root:root"}:
            findings.append(_finding(
                relative, "container-root-user", "medium",
                f"{prefix} explicitly runs as root; prefer a non-root user.",
            ))
        capabilities = service.get("cap_add", [])
        if isinstance(capabilities, str):
            capabilities = [capabilities]
        if isinstance(capabilities, list) and any(
            str(cap).upper().removeprefix("CAP_")
            in {"SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "ALL"}
            for cap in capabilities
        ):
            findings.append(_finding(
                relative, "container-dangerous-capability", "high",
                f"{prefix} adds a powerful Linux capability; grant only the minimum required capability.",
            ))
        security_opts = service.get("security_opt", [])
        if isinstance(security_opts, str):
            security_opts = [security_opts]
        if isinstance(security_opts, list) and any(
            str(opt).lower().replace("=", ":")
            in {"seccomp:unconfined", "apparmor:unconfined"}
            for opt in security_opts
        ):
            findings.append(_finding(
                relative, "container-unconfined-security-profile", "high",
                f"{prefix} disables a default confinement profile; retain seccomp/AppArmor unless a reviewed exception exists.",
            ))
        volumes = service.get("volumes", [])
        if isinstance(volumes, list):
            for volume in volumes:
                source = ""
                target = ""
                if isinstance(volume, str):
                    parts = volume.split(":")
                    source = parts[0] if parts else ""
                    target = parts[1] if len(parts) > 1 else ""
                elif isinstance(volume, dict):
                    source = str(volume.get("source", ""))
                    target = str(volume.get("target", ""))
                if source == "/var/run/docker.sock" or target == "/var/run/docker.sock":
                    findings.append(_finding(
                        relative, "container-docker-socket-mounted", "high",
                        f"{prefix} mounts the Docker daemon socket, which can grant host-level control.",
                    ))
                    break
    return findings, shape_error


def scan_container_repository(directory="."):
    """Scan Dockerfiles and Compose files without building or running containers."""
    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Invalid repository directory: {root}")

    files = []
    errors = []

    def _on_error(error):
        errors.append(str(getattr(error, "filename", None) or error))

    for current, dirs, names in os.walk(root, followlinks=False, onerror=_on_error):
        current_path = Path(current)
        dirs[:] = sorted(
            name for name in dirs
            if name not in IGNORED_DIRS and not (current_path / name).is_symlink()
        )
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                continue
            if name == "Dockerfile" or name.startswith("Dockerfile.") or name in COMPOSE_NAMES:
                if len(files) >= MAX_CONTAINER_FILES:
                    errors.append("container file collection limit reached")
                    dirs[:] = []
                    break
                files.append(path)

    findings = []
    for path in files:
        relative = path.relative_to(root).as_posix()
        try:
            if path.stat().st_size > MAX_CONFIG_BYTES:
                findings.append(_finding(
                    relative, "container-file-too-large", "warning",
                    "Container configuration exceeds the size limit; its security settings were not evaluated.",
                ))
                errors.append(relative)
                continue
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            findings.append(_finding(
                relative, "container-file-read-error", "warning",
                "Container configuration could not be read; its security settings were not evaluated.",
            ))
            errors.append(relative)
            continue
        if path.name in COMPOSE_NAMES:
            compose_findings, parse_error = _scan_compose(relative, content)
            findings.extend(compose_findings)
            if parse_error:
                errors.append(relative)
        else:
            findings.extend(_scan_dockerfile(path, relative, content))

    result = {
        "engine": "MIZAN Container Scanner",
        "version": __version__,
        "repository": str(root),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "findings": findings,
        "mode": "read-only",
        "execution_performed": False,
    }
    if errors:
        result["error"] = (
            "container scan incomplete; unreadable or invalid configuration: "
            + ", ".join(sorted(errors))
        )
    return result
