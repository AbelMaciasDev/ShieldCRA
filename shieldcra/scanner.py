"""Orquestador principal de escaneo EU CRA + AI Act (local, archivos y GitHub)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import requests

from shieldcra.ai_bom import detect_ai_bom
from shieldcra.models import (
    Component,
    GapRecommendation,
    RepoHygiene,
    ScanReport,
)
from shieldcra.parsers import deduplicate_components, parse_manifest
from shieldcra.sbom import generate_cyclonedx_16, validate_bsi_tr_03183_2
from shieldcra.vuln import scan_vulnerabilities

# Archivos que analizamos al recorrer un repositorio local o remoto
MANIFEST_FILENAMES = {
    "package.json",
    "package-lock.json",
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-prod.txt",
    "pyproject.toml",
    "poetry.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "go.mod",
    "cargo.lock",
    "pubspec.yaml",
    "pubspec.lock",
    "dockerfile",
}

LOCKFILE_NAMES = {
    "package-lock.json",
    "poetry.lock",
    "cargo.lock",
    "pubspec.lock",
    "go.sum",
    "yarn.lock",
    "pnpm-lock.yaml",
}

IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".dart_tool",
    ".idea",
    ".vscode",
}


def _compute_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _evaluate_hygiene(all_paths: list[str], components: list[Component]) -> RepoHygiene:
    """Detecta artefactos de seguridad e higiene exigidos por la EU CRA."""
    norm_paths = [p.replace("\\", "/") for p in all_paths]
    lower_names = {PurePosixPath(p).name.lower() for p in norm_paths}
    lower_paths = [p.lower() for p in norm_paths]

    has_security_md = "security.md" in lower_names or any(
        p.endswith(".github/security.md") for p in lower_paths
    )
    has_security_txt = "security.txt" in lower_names or any(
        ".well-known/security.txt" in p for p in lower_paths
    )
    has_license = any(n.startswith("license") or n.startswith("copying") for n in lower_names)
    has_ci_workflow = any(
        ".github/workflows/" in p or ".gitlab-ci.yml" in p or "jenkinsfile" in p
        for p in lower_paths
    )
    has_lockfile = any(n in LOCKFILE_NAMES for n in lower_names)
    has_existing_sbom = any(
        ("sbom" in n or "cdx" in n or "cyclonedx" in n or "spdx" in n) and n.endswith(".json")
        for n in lower_names
    )
    ecosystems = sorted({c.ecosystem for c in components})

    return RepoHygiene(
        has_security_md=has_security_md,
        has_security_txt=has_security_txt,
        has_license=has_license,
        has_ci_workflow=has_ci_workflow,
        has_lockfile=has_lockfile,
        has_existing_sbom=has_existing_sbom,
        detected_ecosystems=ecosystems,
        scanned_files=sorted(norm_paths)[:60],
    )


def _calculate_scores_and_gaps(
    components: list[Component],
    vulnerabilities: list[Any],
    ai_bom: list[Any],
    bsi_validation: Any,
    hygiene: RepoHygiene,
) -> tuple[int, dict[str, int], list[GapRecommendation]]:
    """Calcula el CRA Readiness Score (0-100) en 5 pilares y genera brechas priorizadas."""
    gaps: list[GapRecommendation] = []

    # Pilar 1: SBOM & BSI TR-03183-2 Readiness (25 pts)
    sbom_pts = 0
    if len(components) > 0:
        sbom_pts += 10
        if bsi_validation.compliant:
            sbom_pts += 10
        else:
            sbom_pts += round(10 * (bsi_validation.score / 100))
        if hygiene.has_existing_sbom:
            sbom_pts += 5
        else:
            gaps.append(
                GapRecommendation(
                    id="GAP-SBOM-CI",
                    severity="HIGH",
                    regulation="EU CRA Annex I Part II & BSI TR-03183-2",
                    title="No automated SBOM committed or generated in release pipeline",
                    description="No pre-existing CycloneDX/SPDX SBOM was found in the repository. Under the CRA, manufacturers must draw up and maintain a machine-readable SBOM for every release.",
                    remediation="Add the ShieldCRA GitHub Action to generate a BSI TR-03183-2 compliant CycloneDX 1.6 SBOM on every tag and archive it in your 10-year vault.",
                )
            )
    else:
        gaps.append(
            GapRecommendation(
                id="GAP-SBOM-EMPTY",
                severity="MEDIUM",
                regulation="EU CRA Annex I Part II",
                title="No supported dependency manifest detected",
                description="ShieldCRA could not find package manifests (requirements.txt, package.json, pom.xml, go.mod, Cargo.lock, pubspec.yaml, Dockerfile).",
                remediation="Upload a lockfile or run `shieldcra scan` from the repository root containing your dependency manifests.",
            )
        )

    # Pilar 2: Vulnerability Posture (25 pts)
    crit_count = sum(1 for v in vulnerabilities if v.severity == "CRITICAL")
    high_count = sum(1 for v in vulnerabilities if v.severity == "HIGH")
    med_count = sum(1 for v in vulnerabilities if v.severity == "MEDIUM")
    kev_count = sum(1 for v in vulnerabilities if v.cisa_kev)

    vuln_pts = 25 - (crit_count * 10) - (high_count * 5) - (med_count * 2) - (kev_count * 6)
    vuln_pts = max(0, min(25, vuln_pts))

    if kev_count > 0:
        gaps.append(
            GapRecommendation(
                id="GAP-ENISA-24H",
                severity="CRITICAL",
                regulation="EU CRA Article 14 (Active since Sept 11, 2026)",
                title=f"{kev_count} actively exploited vulnerability (CISA KEV) detected",
                description="Actively exploited vulnerabilities trigger mandatory 24-hour early warning notification to ENISA/CSIRT via the EU Single Reporting Platform.",
                remediation="Patch immediately and open an ENISA Art. 14 incident workflow in ShieldCRA to track your 24h / 72h / 14-day legal deadlines.",
            )
        )
    if crit_count > 0 or high_count > 0:
        gaps.append(
            GapRecommendation(
                id="GAP-VULN-PATCH",
                severity="CRITICAL" if crit_count > 0 else "HIGH",
                regulation="EU CRA Annex I Part I (Essential Requirements)",
                title=f"{crit_count} Critical and {high_count} High known vulnerabilities present",
                description="Products placed on the EU market must be delivered without known exploitable vulnerabilities.",
                remediation="Upgrade affected packages to their patched versions and enforce `shieldcra scan --fail-under 75` in CI/CD.",
            )
        )

    # Pilar 3: CVD & Security Hygiene (20 pts)
    hygiene_pts = 0
    if hygiene.has_security_md:
        hygiene_pts += 7
    else:
        gaps.append(
            GapRecommendation(
                id="GAP-CVD-POLICY",
                severity="HIGH",
                regulation="EU CRA Annex I Part II (5) — CVD Policy",
                title="Missing Coordinated Vulnerability Disclosure policy (SECURITY.md)",
                description="Manufacturers must establish and publish a policy on coordinated vulnerability disclosure with a clear contact address.",
                remediation="Publish a ShieldCRA public CVD portal (`/security/<org>`) and commit a SECURITY.md pointing to it.",
            )
        )

    if hygiene.has_security_txt:
        hygiene_pts += 6
    else:
        gaps.append(
            GapRecommendation(
                id="GAP-SECURITY-TXT",
                severity="MEDIUM",
                regulation="EU CRA Art. 13 & RFC 9116 Best Practice",
                title="Missing /.well-known/security.txt contact descriptor",
                description="Security researchers and CSIRTs expect a standardized RFC 9116 security.txt file to report flaws quickly.",
                remediation="Generate and host a signed security.txt directly from the ShieldCRA CVD module.",
            )
        )

    if hygiene.has_ci_workflow:
        hygiene_pts += 4
    else:
        gaps.append(
            GapRecommendation(
                id="GAP-CICD-CHECKS",
                severity="MEDIUM",
                regulation="EU CRA Annex I Part II (Vulnerability Handling)",
                title="No CI/CD automated security workflow detected",
                description="Continuous vulnerability handling throughout the product support period requires automated checks on every release.",
                remediation="Add `.github/workflows/shieldcra.yml` to run automated SBOM and CVE verification on pull requests and releases.",
            )
        )

    if hygiene.has_license:
        hygiene_pts += 3

    # Pilar 4: Supply Chain & Pinning Hygiene (15 pts)
    pinned_ratio = (
        sum(1 for c in components if c.pinned) / len(components) if components else 0.0
    )
    supply_pts = round(10 * pinned_ratio) + (5 if hygiene.has_lockfile else 0)
    supply_pts = min(15, supply_pts)

    if components and (not hygiene.has_lockfile or pinned_ratio < 0.7):
        gaps.append(
            GapRecommendation(
                id="GAP-PIN-VERSIONS",
                severity="MEDIUM",
                regulation="EU CRA Annex VII & BSI TR-03183-2",
                title="Unpinned dependencies or missing lockfile",
                description=f"Only {round(pinned_ratio * 100)}% of detected components have exact pinned versions. Unpinned ranges undermine reproducible SBOMs.",
                remediation="Commit a lockfile (poetry.lock, package-lock.json, Cargo.lock, pubspec.lock) and pin production container base tags.",
            )
        )

    # Pilar 5: EU AI Act & Technical Documentation Readiness (15 pts)
    ai_pts = 15
    if ai_bom:
        art50_items = [a for a in ai_bom if a.transparency_art50]
        ai_pts = 8  # Descuenta hasta documentar formalmente el inventario y transparencia Art. 50
        gaps.append(
            GapRecommendation(
                id="GAP-AI-ACT",
                severity="HIGH" if art50_items else "MEDIUM",
                regulation="EU AI Act Article 50 & Article 4",
                title=f"{len(ai_bom)} AI/ML components detected — EU AI Act inventory required",
                description="Your product integrates generative AI or ML dependencies. You must maintain an AI system inventory, verify Art. 50 transparency disclosures, and review Annex III high-risk applicability.",
                remediation="Export the ShieldCRA AI BOM & Annex VII Technical Documentation bundle to document your AI providers and human oversight controls.",
            )
        )
    else:
        # Aunque no haya IA, recuerda que el Expediente Técnico Anexo VII es obligatorio antes de dic 2027
        ai_pts = 12
        gaps.append(
            GapRecommendation(
                id="GAP-ANNEX-VII",
                severity="MEDIUM",
                regulation="EU CRA Annex VII & Annex V (Mandatory Dec 11, 2027)",
                title="Technical Documentation (Annex VII) & EU Declaration of Conformity (Annex V) not archived",
                description="Before affixing the CE mark, manufacturers must compile Annex VII technical documentation and retain it with the Annex V Declaration for 10 years.",
                remediation="Archive this release in ShieldCRA Vault to generate your Annex VII Technical File and Annex V Declaration PDFs with a SHA-256 chain.",
            )
        )

    pillars = {
        "sbom_bsi": sbom_pts,
        "vulnerabilities": vuln_pts,
        "cvd_hygiene": hygiene_pts,
        "supply_chain": supply_pts,
        "ai_act_docs": ai_pts,
    }
    total_score = max(0, min(100, sum(pillars.values())))

    # Ordena recomendaciones por severidad
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    gaps.sort(key=lambda g: sev_order.get(g.severity, 9))
    return total_score, pillars, gaps


def scan_files(
    files_map: dict[str, str],
    project_name: str = "scanned-project",
    project_version: str = "1.0.0",
    source_type: str = "upload",
    source_ref: str = "uploaded-manifests",
    creator_org: str = "ShieldCRA Scanner",
    creator_contact: str = "security@shieldcra.eu",
    all_repo_paths: list[str] | None = None,
    online_vuln_lookup: bool = True,
) -> ScanReport:
    """Analiza un diccionario {ruta_archivo: contenido} y devuelve un ScanReport completo."""
    raw_components: list[Component] = []
    for path, content in files_map.items():
        if not content:
            continue
        raw_components.extend(parse_manifest(path, content))

    components = deduplicate_components(raw_components)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    sbom = generate_cyclonedx_16(
        project_name=project_name,
        project_version=project_version,
        components=components,
        creator_org=creator_org,
        creator_contact=creator_contact,
        timestamp_iso=now_iso,
    )
    bsi_validation = validate_bsi_tr_03183_2(sbom)
    vulnerabilities = scan_vulnerabilities(components, online=online_vuln_lookup)
    ai_bom = detect_ai_bom(components)

    paths_for_hygiene = all_repo_paths if all_repo_paths is not None else list(files_map.keys())
    hygiene = _evaluate_hygiene(paths_for_hygiene, components)

    score, pillars, recommendations = _calculate_scores_and_gaps(
        components=components,
        vulnerabilities=vulnerabilities,
        ai_bom=ai_bom,
        bsi_validation=bsi_validation,
        hygiene=hygiene,
    )

    digest_payload = json.dumps(
        {
            "project": project_name,
            "version": project_version,
            "scanned_at": now_iso,
            "score": score,
            "components": [c.purl for c in components],
            "vulns": [v.id for v in vulnerabilities],
        },
        sort_keys=True,
    ).encode("utf-8")
    report_sha256 = hashlib.sha256(digest_payload).hexdigest()

    return ScanReport(
        project_name=project_name,
        project_version=project_version,
        scanned_at=now_iso,
        source_type=source_type,
        source_ref=source_ref,
        cra_score=score,
        grade=_compute_grade(score),
        pillar_scores=pillars,
        components=components,
        vulnerabilities=vulnerabilities,
        ai_bom=ai_bom,
        bsi_validation=bsi_validation,
        hygiene=hygiene,
        recommendations=recommendations,
        sbom_cyclonedx=sbom,
        report_sha256=report_sha256,
    )


def scan_directory(
    root_path: str | Path,
    project_name: str | None = None,
    project_version: str = "1.0.0",
    creator_org: str = "ShieldCRA CLI",
    creator_contact: str = "security@shieldcra.eu",
    online_vuln_lookup: bool = True,
) -> ScanReport:
    """Escanea recursivamente un directorio local de proyecto."""
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    resolved_name = project_name or root.name
    files_map: dict[str, str] = {}
    all_paths: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            all_paths.append(rel)
            lower_name = fname.lower()
            if (
                lower_name in MANIFEST_FILENAMES
                or (lower_name.startswith("requirements") and lower_name.endswith(".txt"))
                or lower_name.startswith("dockerfile.")
            ):
                try:
                    if full.stat().st_size <= 2_500_000:
                        files_map[rel] = full.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

    return scan_files(
        files_map=files_map,
        project_name=resolved_name,
        project_version=project_version,
        source_type="local",
        source_ref=str(root),
        creator_org=creator_org,
        creator_contact=creator_contact,
        all_repo_paths=all_paths,
        online_vuln_lookup=online_vuln_lookup,
    )


def _extract_github_owner_repo(repo_url: str) -> tuple[str, str]:
    """Extrae (owner, repo) desde una URL de GitHub o formato owner/repo."""
    cleaned = repo_url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)", cleaned)
    if m:
        return m.group(1), m.group(2)
    m_short = re.match(r"^([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)$", cleaned)
    if m_short:
        return m_short.group(1), m_short.group(2)
    raise ValueError("Invalid GitHub repository URL. Expected 'https://github.com/owner/repo' or 'owner/repo'.")


def scan_github_repo(
    repo_url: str,
    github_token: str | None = None,
    online_vuln_lookup: bool = True,
    timeout_seconds: float = 8.0,
) -> ScanReport:
    """Escanea un repositorio público de GitHub vía REST API sin clonar archivos en disco."""
    owner, repo = _extract_github_owner_repo(repo_url)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ShieldCRA-Scanner/1.0",
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    repo_resp = requests.get(
        f"https://api.github.com/repos/{owner}/{repo}",
        headers=headers,
        timeout=timeout_seconds,
    )
    if repo_resp.status_code == 404:
        raise ValueError(f"GitHub repository '{owner}/{repo}' not found or private.")
    if repo_resp.status_code == 403:
        raise RuntimeError("GitHub API rate limit reached. Provide a GITHUB_TOKEN or upload your lockfile directly.")
    if repo_resp.status_code != 200:
        raise RuntimeError(f"GitHub API returned status {repo_resp.status_code}.")

    repo_meta = repo_resp.json()
    default_branch = repo_meta.get("default_branch") or "main"

    tree_resp = requests.get(
        f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1",
        headers=headers,
        timeout=timeout_seconds,
    )
    if tree_resp.status_code != 200:
        raise RuntimeError(f"Failed to read repository file tree (status {tree_resp.status_code}).")

    tree_items = tree_resp.json().get("tree") or []
    all_paths = [item["path"] for item in tree_items if item.get("type") == "blob" and item.get("path")]

    # Selecciona hasta 12 manifiestos relevantes priorizando raíz y lockfiles
    candidate_manifests: list[str] = []
    for p in all_paths:
        lower_name = PurePosixPath(p).name.lower()
        if (
            lower_name in MANIFEST_FILENAMES
            or (lower_name.startswith("requirements") and lower_name.endswith(".txt"))
            or lower_name.startswith("dockerfile.")
        ):
            candidate_manifests.append(p)

    candidate_manifests.sort(key=lambda p: (p.count("/"), p))
    files_map: dict[str, str] = {}

    for rel_path in candidate_manifests[:12]:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{rel_path}"
        try:
            r = requests.get(raw_url, headers={"User-Agent": "ShieldCRA-Scanner/1.0"}, timeout=timeout_seconds)
            if r.status_code == 200 and len(r.text) <= 2_500_000:
                files_map[rel_path] = r.text
        except Exception:
            continue

    return scan_files(
        files_map=files_map,
        project_name=f"{owner}/{repo}",
        project_version=default_branch,
        source_type="github",
        source_ref=f"https://github.com/{owner}/{repo}",
        creator_org=owner,
        creator_contact=f"security@{owner.lower()}.example",
        all_repo_paths=all_paths,
        online_vuln_lookup=online_vuln_lookup,
    )


def format_pr_markdown(report: ScanReport) -> str:
    """Genera un comentario Markdown listo para Pull Requests de GitHub Actions."""
    summary = report.to_dict(include_sbom=False)["summary"]
    badge_emoji = "✅" if report.cra_score >= 75 else ("⚠️" if report.cra_score >= 50 else "🚨")
    lines = [
        f"## {badge_emoji} ShieldCRA — EU CRA & AI Act Readiness Report",
        "",
        f"**Score:** `{report.cra_score}/100` (Grade **{report.grade}**) | **BSI TR-03183-2 SBOM:** `{'PASS' if report.bsi_validation.compliant else 'FAIL'}`",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| Components in CycloneDX 1.6 SBOM | {summary['total_components']} |",
        f"| Critical / High Vulnerabilities | {summary['vulnerabilities_critical']} / {summary['vulnerabilities_high']} |",
        f"| Actively Exploited (ENISA 24h Art. 14) | {summary['actively_exploited_kev']} |",
        f"| EU AI Act Components (AI BOM) | {summary['ai_components_total']} |",
        "",
    ]
    if report.recommendations:
        lines.append("### Top Priority Gaps")
        for g in report.recommendations[:5]:
            lines.append(f"- **[{g.severity}] {g.title}** (*{g.regulation}*) — {g.remediation}")
        lines.append("")
    lines.append(
        f"_Report SHA-256: `{report.report_sha256[:16]}...` · Powered by [ShieldCRA](https://shieldcra.eu)_"
    )
    return "\n".join(lines)
