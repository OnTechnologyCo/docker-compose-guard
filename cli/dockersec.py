#!/usr/bin/env python3
"""Zero-dependency Dockerfile & docker-compose.yml CIS/OWASP security auditor."""

from __future__ import annotations

import json
import pathlib
import re
import sys
from typing import Any, Dict, List

SECRET_KEY_VAL_RE = re.compile(
    r"(?im)(?:API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY|AWS_SECRET)\s*[:=]\s*[\"']?(?!\$\{?[A-Z0-9_]+\}?)([A-Za-z0-9._:/+=-]{12,})[\"']?"
)
KNOWN_KEY_RE = re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")


def audit_dockerfile(content: str, filename: str = "Dockerfile") -> Dict[str, Any]:
    text = str(content or "")
    findings: List[Dict[str, Any]] = []
    penalty = 0

    def add(rule: str, severity: str, weight: int, message: str, fix: str) -> None:
        nonlocal penalty
        penalty += weight
        findings.append({"file": filename, "rule": rule, "severity": severity, "message": message, "fix": fix})

    # 1. Unpinned :latest or untagged FROM image
    from_lines = re.findall(r"(?im)^\s*FROM\s+([^\s]+)", text)
    for img in from_lines:
        if img.lower() == "scratch":
            continue
        if img.endswith(":latest") or (":" not in img and "@" not in img):
            add("DOCKER_UNPINNED_BASE_IMAGE", "HIGH", 16, f'Base image "{img}" is unpinned (uses :latest or no tag).', "Pin to an explicit version tag or sha256 digest.")
            break

    # 2. Running as root (missing non-root USER instruction)
    users = re.findall(r"(?im)^\s*USER\s+([^\s]+)", text)
    if not users or users[-1].lower() in {"root", "0", "0:0"}:
        add("DOCKER_RUNS_AS_ROOT", "HIGH", 18, "Container runs as root (missing non-root `USER` instruction).", "Create and switch to a non-root user (`USER appuser`).")

    # 3. Hardcoded secrets in ENV/ARG
    if SECRET_KEY_VAL_RE.search(text) or KNOWN_KEY_RE.search(text):
        add("DOCKER_HARDCODED_SECRET", "CRITICAL", 30, "Hardcoded secret or API key detected in Dockerfile ENV/ARG (persists in image layers).", "Inject secrets at runtime via Docker secrets or env files.")

    # 4. Pipe-to-shell curl/wget in RUN
    if re.search(r"(?im)^\s*RUN\b[^\n]*(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash)", text):
        add("DOCKER_PIPE_TO_SHELL", "HIGH", 18, "Unverified `curl/wget | sh` remote script execution in RUN layer.", "Download, verify SHA256 checksum, then execute.")

    # 5. Missing HEALTHCHECK
    if not re.search(r"(?im)^\s*HEALTHCHECK\b", text):
        add("DOCKER_MISSING_HEALTHCHECK", "LOW", 6, "Dockerfile omits a `HEALTHCHECK` instruction.", "Add `HEALTHCHECK` so orchestrators detect hung containers.")

    # 6. ADD used for remote URL or plain files instead of COPY
    if re.search(r"(?im)^\s*ADD\s+https?://", text):
        add("DOCKER_REMOTE_ADD", "MEDIUM", 12, "`ADD https://...` downloads unverified remote files.", "Use `RUN curl` with checksum verification or `COPY`.")

    score = max(0, 100 - min(100, penalty))
    grade = "HARDENED" if score >= 85 else ("WARN" if score >= 55 else "VULNERABLE")
    return {"file": filename, "score": score, "grade": grade, "finding_count": len(findings), "findings": findings}


def audit_compose(content: str, filename: str = "docker-compose.yml") -> Dict[str, Any]:
    text = str(content or "")
    findings: List[Dict[str, Any]] = []
    penalty = 0

    def add(rule: str, severity: str, weight: int, message: str, fix: str) -> None:
        nonlocal penalty
        penalty += weight
        findings.append({"file": filename, "rule": rule, "severity": severity, "message": message, "fix": fix})

    # 1. privileged: true
    if re.search(r"(?im)^\s*privileged\s*:\s*true\b", text):
        add("COMPOSE_PRIVILEGED_CONTAINER", "CRITICAL", 35, "`privileged: true` grants full host kernel/device access (trivial container escape).", "Remove `privileged: true` and grant only minimal Linux capabilities.")

    # 2. Mounted /var/run/docker.sock
    if "/var/run/docker.sock" in text:
        add("COMPOSE_DOCKER_SOCK_MOUNT", "CRITICAL", 30, "Mounting `/var/run/docker.sock` gives the container root-equivalent host control.", "Remove docker.sock mount or isolate behind a read-only socket proxy.")

    # 3. network_mode: host
    if re.search(r"(?im)^\s*network_mode\s*:\s*[\"']?host[\"']?\b", text):
        add("COMPOSE_HOST_NETWORK", "HIGH", 18, "`network_mode: host` bypasses Docker network isolation.", "Use explicit bridge networks and publish only required ports.")

    # 4. Unpinned :latest image
    if re.search(r"(?im)^\s*image\s*:\s*[^\s#]+:latest\b", text):
        add("COMPOSE_UNPINNED_LATEST", "MEDIUM", 12, "Service uses `:latest` image tag.", "Pin images to explicit semver tags or digests.")

    # 5. Hardcoded secrets in environment
    if SECRET_KEY_VAL_RE.search(text) or KNOWN_KEY_RE.search(text):
        add("COMPOSE_HARDCODED_SECRET", "CRITICAL", 28, "Hardcoded secret/password found in Compose environment block.", "Use `${VAR}` interpolation from `.env` or Docker `secrets:`.")

    # 6. Exposed 0.0.0.0 database ports (Postgres/MySQL/Redis/Mongo)
    if re.search(r"(?im)(?:^|\s|[\"'-])(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017)\s*:\s*(?:5432|3306|6379|27017)", text):
        if "127.0.0.1:" not in text:
            add("COMPOSE_PUBLIC_DB_PORT", "HIGH", 18, "Database port (5432/3306/6379/27017) bound publicly instead of `127.0.0.1:`.", "Bind internal DB ports to `127.0.0.1:5432:5432` or omit host port mapping.")

    score = max(0, 100 - min(100, penalty))
    grade = "HARDENED" if score >= 85 else ("WARN" if score >= 55 else "VULNERABLE")
    return {"file": filename, "score": score, "grade": grade, "finding_count": len(findings), "findings": findings}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python dockersec.py <Dockerfile-or-docker-compose.yml>")
        sys.exit(1)
    p = pathlib.Path(sys.argv[1])
    raw = p.read_text(encoding="utf-8", errors="ignore")
    out = audit_compose(raw, p.name) if p.suffix.lower() in {".yml", ".yaml"} else audit_dockerfile(raw, p.name)
    print(json.dumps(out, indent=2))
