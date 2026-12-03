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
K8S_DIR_HINTS = {"k8s", "kubernetes", "manifests"}
K8S_MANIFEST_STEMS = {
    "pod", "deployment", "statefulset", "daemonset", "job",
    "cronjob", "replicaset", "replicationcontroller",
}
K8S_KINDS = {
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job",
    "CronJob", "ReplicaSet", "ReplicationController",
}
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


def _looks_like_kubernetes_manifest(path, root):
    relative = path.relative_to(root)
    parts = {part.lower() for part in relative.parts[:-1]}
    return (
        bool(parts & K8S_DIR_HINTS)
        or path.stem.lower() in K8S_MANIFEST_STEMS
        or path.name.lower().startswith(("k8s-", "kube-"))
    )


def _pod_spec(document):
    kind = document.get("kind")
    spec = document.get("spec", {})
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec if spec else None
    if kind == "CronJob":
        job_template = spec.get("jobTemplate", {})
        job_spec = job_template.get("spec", {}) if isinstance(job_template, dict) else {}
        template = job_spec.get("template", {}) if isinstance(job_spec, dict) else {}
    else:
        template = spec.get("template", {})
    if not isinstance(template, dict):
        return None
    pod_spec = template.get("spec", {})
    return pod_spec if isinstance(pod_spec, dict) and pod_spec else None


def _scan_kubernetes(relative, content):
    try:
        documents = list(yaml.safe_load_all(content))
    except yaml.YAMLError:
        return [_finding(
            relative, "k8s-manifest-parse-error", "warning",
            "Kubernetes manifest is invalid YAML; pod security settings were not evaluated.",
        )], True

    findings = []
    shape_error = False
    for document in documents:
        if not isinstance(document, dict) or document.get("kind") not in K8S_KINDS:
            continue
        pod_spec = _pod_spec(document)
        if pod_spec is None:
            findings.append(_finding(
                relative, "k8s-manifest-invalid-shape", "warning",
                "Kubernetes workload manifest has no supported pod spec; its security settings were not evaluated.",
            ))
            shape_error = True
            continue

        if pod_spec.get("hostNetwork") is True:
            findings.append(_finding(
                relative, "k8s-host-network", "medium",
                "Pod shares the host network namespace; verify this exposure is required.",
            ))
        if pod_spec.get("hostPID") is True or pod_spec.get("hostIPC") is True:
            findings.append(_finding(
                relative, "k8s-host-namespace", "high",
                "Pod shares a host PID or IPC namespace; remove host namespace access unless essential.",
            ))
        if pod_spec.get("automountServiceAccountToken") is True:
            findings.append(_finding(
                relative, "k8s-service-account-token-auto-mounted", "medium",
                "Pod explicitly auto-mounts a service-account token; disable it when the workload does not need Kubernetes API access.",
            ))

        pod_security = pod_spec.get("securityContext", {})
        if not isinstance(pod_security, dict):
            pod_security = {}
        volumes = pod_spec.get("volumes", [])
        if isinstance(volumes, list):
            for volume in volumes:
                if isinstance(volume, dict) and isinstance(volume.get("hostPath"), dict):
                    findings.append(_finding(
                        relative, "k8s-hostpath-volume", "high",
                        "Pod mounts a hostPath volume; restrict host filesystem exposure and prefer a managed volume.",
                    ))
                    break

        containers = []
        for key in ("containers", "initContainers", "ephemeralContainers"):
            value = pod_spec.get(key, [])
            if isinstance(value, list):
                containers.extend(item for item in value if isinstance(item, dict))

        for container in containers:
            name = str(container.get("name", "<unnamed>"))
            security = container.get("securityContext", {})
            if not isinstance(security, dict):
                security = {}
            if security.get("privileged") is True:
                findings.append(_finding(
                    relative, "k8s-privileged-container", "high",
                    f"Container {name!r} runs privileged; remove privileged mode.",
                ))
            if security.get("allowPrivilegeEscalation") is True:
                findings.append(_finding(
                    relative, "k8s-allow-privilege-escalation", "high",
                    f"Container {name!r} allows privilege escalation; set allowPrivilegeEscalation: false.",
                ))
            run_as_user = security.get("runAsUser", pod_security.get("runAsUser"))
            run_as_non_root = security.get("runAsNonRoot", pod_security.get("runAsNonRoot"))
            if str(run_as_user).strip() == "0" or (run_as_non_root is False and run_as_user is None):
                findings.append(_finding(
                    relative, "k8s-root-container", "medium",
                    f"Container {name!r} can run as root; set a non-zero runAsUser and runAsNonRoot: true.",
                ))
            capabilities = security.get("capabilities", {})
            additions = capabilities.get("add", []) if isinstance(capabilities, dict) else []
            if isinstance(additions, list) and any(
                str(cap).upper().removeprefix("CAP_")
                in {"SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "ALL"}
                for cap in additions
            ):
                findings.append(_finding(
                    relative, "k8s-dangerous-capability", "high",
                    f"Container {name!r} adds a powerful Linux capability; grant only the minimum required capability.",
                ))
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
            if (
                name == "Dockerfile" or name.startswith("Dockerfile.")
                or name in COMPOSE_NAMES
                or (
                    path.suffix.lower() in {".yaml", ".yml"}
                    and _looks_like_kubernetes_manifest(path, root)
                )
            ):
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
        elif path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
            findings.extend(_scan_dockerfile(path, relative, content))
        else:
            k8s_findings, parse_error = _scan_kubernetes(relative, content)
            findings.extend(k8s_findings)
            if parse_error:
                errors.append(relative)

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
