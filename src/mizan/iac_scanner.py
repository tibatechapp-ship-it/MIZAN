"""Read-only CloudFormation IAM and network exposure checks."""

import os
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from ._version import __version__

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__", "node_modules",
    "dist", "build", ".pytest_cache", ".mypy_cache", ".mizan",
}
IAC_DIR_HINTS = {"infra", "iac", "aws", "cloudformation", "cfn"}
IAC_FILE_NAMES = {"template.yaml", "template.yml", "template.json"}
MAX_IAC_BYTES = 2 * 1024 * 1024
MAX_IAC_FILES = 10000


class _CloudFormationLoader(yaml.SafeLoader):
    pass


def _construct_intrinsic(loader, tag_suffix, node):
    if isinstance(node, ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, MappingNode):
        return loader.construct_mapping(node)
    return None


_CloudFormationLoader.add_multi_constructor("!", _construct_intrinsic)


def _finding(path, rule, message):
    return {
        "file": path,
        "line": 0,
        "rule": rule,
        "severity": "high",
        "message": message,
    }


def _as_list(value):
    return value if isinstance(value, list) else [value] if value is not None else []


def _is_wildcard(value):
    return value == "*" or (
        isinstance(value, list) and any(item == "*" for item in value)
    )


def _policy_statements(policy_document):
    if not isinstance(policy_document, dict):
        return []
    return _as_list(policy_document.get("Statement"))


def _iam_policy_findings(relative, resource_name, resource_type, properties):
    if resource_type not in {
        "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role",
        "AWS::IAM::User", "AWS::IAM::Group",
    }:
        return []
    documents = []
    if "PolicyDocument" in properties:
        documents.append(properties.get("PolicyDocument"))
    for policy in _as_list(properties.get("Policies")):
        if isinstance(policy, dict):
            documents.append(policy.get("PolicyDocument"))
    findings = []
    for document in documents:
        for statement in _policy_statements(document):
            if not isinstance(statement, dict):
                continue
            if str(statement.get("Effect", "")).lower() != "allow":
                continue
            if _is_wildcard(statement.get("Action")) and _is_wildcard(statement.get("Resource")):
                findings.append(_finding(
                    relative, "iac-iam-full-wildcard-policy",
                    f"IAM resource {resource_name!r} grants Action '*' on Resource '*'; replace it with least-privilege actions and resources.",
                ))
                return findings
    return findings


def _open_admin_ingress(rule):
    if not isinstance(rule, dict):
        return False
    open_cidr = (
        rule.get("CidrIp") == "0.0.0.0/0"
        or rule.get("CidrIpv6") == "::/0"
    )
    if not open_cidr:
        return False
    protocol = str(rule.get("IpProtocol", "")).lower()
    if protocol == "-1":
        return True
    try:
        start = int(rule.get("FromPort"))
        end = int(rule.get("ToPort"))
    except (TypeError, ValueError):
        return False
    return any(start <= port <= end for port in (22, 3389))


def _is_public_principal(value):
    if value == "*":
        return True
    if isinstance(value, dict):
        return any(_is_public_principal(item) for item in value.values())
    if isinstance(value, list):
        return any(_is_public_principal(item) for item in value)
    return False


def _has_s3_action(value):
    actions = _as_list(value)
    return any(
        isinstance(action, str)
        and (action == "*" or action.lower().startswith("s3:"))
        for action in actions
    )


def _scan_template(relative, template):
    if not isinstance(template, dict):
        return [_finding(
            relative, "iac-template-invalid-shape",
            "Infrastructure template root must be a mapping; cloud security settings were not evaluated.",
        )], True
    resources = template.get("Resources", {})
    if not isinstance(resources, dict):
        return [_finding(
            relative, "iac-template-invalid-shape",
            "CloudFormation Resources must be a mapping; resource security settings were not evaluated.",
        )], True

    findings = []
    for resource_name, resource in resources.items():
        if not isinstance(resource, dict):
            continue
        resource_type = resource.get("Type")
        properties = resource.get("Properties", {})
        if not isinstance(properties, dict):
            continue

        findings.extend(
            _iam_policy_findings(relative, resource_name, resource_type, properties)
        )

        if resource_type == "AWS::S3::BucketPolicy":
            for statement in _policy_statements(properties.get("PolicyDocument")):
                if not isinstance(statement, dict):
                    continue
                if (
                    str(statement.get("Effect", "")).lower() == "allow"
                    and _is_public_principal(statement.get("Principal"))
                    and _has_s3_action(statement.get("Action"))
                ):
                    findings.append(_finding(
                        relative, "iac-s3-public-bucket-policy",
                        f"S3 bucket policy {resource_name!r} grants an S3 action to a public principal.",
                    ))
                    break

        if resource_type == "AWS::S3::Bucket":
            access_block = properties.get("PublicAccessBlockConfiguration", {})
            if isinstance(access_block, dict) and any(
                access_block.get(key) is False
                for key in (
                    "BlockPublicAcls", "BlockPublicPolicy",
                    "IgnorePublicAcls", "RestrictPublicBuckets",
                )
            ):
                findings.append(_finding(
                    relative, "iac-s3-public-access-unblocked",
                    f"S3 bucket {resource_name!r} explicitly disables one or more public-access blocks.",
                ))
            if str(properties.get("AccessControl", "")).lower() in {
                "publicread", "publicreadwrite", "authenticatedread"
            }:
                findings.append(_finding(
                    relative, "iac-s3-public-access-unblocked",
                    f"S3 bucket {resource_name!r} declares a public ACL.",
                ))

        ingress_rules = []
        if resource_type == "AWS::EC2::SecurityGroup":
            ingress_rules.extend(_as_list(properties.get("SecurityGroupIngress")))
        elif resource_type == "AWS::EC2::SecurityGroupIngress":
            ingress_rules.append(properties)
        if any(_open_admin_ingress(rule) for rule in ingress_rules):
            findings.append(_finding(
                relative, "iac-open-admin-ingress",
                f"Security group resource {resource_name!r} exposes SSH/RDP or all protocols to the public internet.",
            ))

        if (
            resource_type == "AWS::RDS::DBInstance"
            and properties.get("PubliclyAccessible") is True
        ):
            findings.append(_finding(
                relative, "iac-public-rds-instance",
                f"RDS resource {resource_name!r} is explicitly publicly accessible; restrict network reachability.",
            ))
    return findings, False


def _looks_like_iac_template(path, root):
    relative = path.relative_to(root)
    parts = {part.lower() for part in relative.parts[:-1]}
    name = path.name.lower()
    return (
        bool(parts & IAC_DIR_HINTS)
        or name in IAC_FILE_NAMES
        or name.startswith(("cloudformation-", "cfn-"))
        or path.suffix.lower() == ".template"
    )


def scan_iac_repository(directory="."):
    """Inspect selected CloudFormation templates; never deploy or call cloud APIs."""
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
            if _looks_like_iac_template(path, root):
                if len(files) >= MAX_IAC_FILES:
                    errors.append("IaC file collection limit reached")
                    dirs[:] = []
                    break
                files.append(path)

    findings = []
    for path in files:
        relative = path.relative_to(root).as_posix()
        try:
            if path.stat().st_size > MAX_IAC_BYTES:
                findings.append(_finding(
                    relative, "iac-template-too-large",
                    "Infrastructure template exceeds the size limit; its cloud permissions were not evaluated.",
                ))
                errors.append(relative)
                continue
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            findings.append(_finding(
                relative, "iac-template-read-error",
                "Infrastructure template could not be read; its cloud permissions were not evaluated.",
            ))
            errors.append(relative)
            continue
        try:
            template = yaml.load(content, Loader=_CloudFormationLoader)
        except yaml.YAMLError:
            findings.append(_finding(
                relative, "iac-template-parse-error",
                "CloudFormation template is invalid YAML/JSON; cloud permissions were not evaluated.",
            ))
            errors.append(relative)
            continue
        template_findings, invalid_shape = _scan_template(relative, template)
        findings.extend(template_findings)
        if invalid_shape:
            errors.append(relative)

    result = {
        "engine": "MIZAN Infrastructure-as-Code Scanner",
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
            "IaC scan incomplete; unreadable, invalid, or unsupported templates: "
            + ", ".join(sorted(errors))
        )
    return result
