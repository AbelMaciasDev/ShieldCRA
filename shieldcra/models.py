"""Modelos de dominio del motor de análisis ShieldCRA."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Component:
    """Representa una dependencia o componente detectado en el software."""

    name: str
    version: str
    ecosystem: str  # PyPI, npm, Maven, Go, crates.io, Pub, Docker
    purl: str
    component_type: str = "library"  # library, framework, container, application
    source_file: str = ""
    license_id: str = "UNKNOWN"
    pinned: bool = True
    sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Vulnerability:
    """Vulnerabilidad detectada asociada a un componente."""

    id: str
    package_name: str
    package_version: str
    ecosystem: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    cvss_score: float
    summary: str
    fixed_version: str = ""
    cisa_kev: bool = False  # Indica explotación activa conocida (dispara Art. 14 CRA 24h)
    reference_url: str = ""
    source: str = "OSV.dev"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AIBOMItem:
    """Componente de inteligencia artificial detectado para el inventario EU AI Act."""

    package_name: str
    version: str
    provider: str
    category: str  # LLM API, ML Framework, Agent Orchestrator, Vector DB, Speech/Vision
    ai_act_role: str  # GPAI Integrator, AI System Deployer, Model Runtime
    transparency_art50: bool
    risk_hint: str  # Minimal/Limited, Review Annex III High-Risk
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BSICheckItem:
    """Resultado de una comprobación individual del estándar BSI TR-03183-2."""

    code: str
    title: str
    passed: bool
    detail: str
    mandatory: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BSICheckResult:
    """Resultado global de validación de un SBOM frente a BSI TR-03183-2."""

    compliant: bool
    score: int
    standard: str = "BSI TR-03183-2 (v2.0)"
    bom_format: str = "CycloneDX"
    spec_version: str = "1.6"
    checks: list[BSICheckItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliant": self.compliant,
            "score": self.score,
            "standard": self.standard,
            "bom_format": self.bom_format,
            "spec_version": self.spec_version,
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass
class GapRecommendation:
    """Recomendación priorizada con referencia exacta al articulado CRA / AI Act."""

    id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    regulation: str  # EU CRA Art. 14, EU CRA Annex I, EU CRA Annex VII, EU AI Act Art. 50
    title: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RepoHygiene:
    """Señales de higiene de seguridad detectadas en el repositorio."""

    has_security_md: bool = False
    has_security_txt: bool = False
    has_license: bool = False
    has_ci_workflow: bool = False
    has_lockfile: bool = False
    has_existing_sbom: bool = False
    detected_ecosystems: list[str] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Informe completo de preparación para EU CRA y EU AI Act."""

    project_name: str
    project_version: str
    scanned_at: str
    source_type: str  # local, upload, github
    source_ref: str
    cra_score: int
    grade: str  # A, B, C, D, F
    pillar_scores: dict[str, int]
    components: list[Component]
    vulnerabilities: list[Vulnerability]
    ai_bom: list[AIBOMItem]
    bsi_validation: BSICheckResult
    hygiene: RepoHygiene
    recommendations: list[GapRecommendation]
    sbom_cyclonedx: dict[str, Any]
    report_sha256: str

    def to_dict(self, include_sbom: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "project_name": self.project_name,
            "project_version": self.project_version,
            "scanned_at": self.scanned_at,
            "source_type": self.source_type,
            "source_ref": self.source_ref,
            "cra_score": self.cra_score,
            "grade": self.grade,
            "pillar_scores": self.pillar_scores,
            "summary": {
                "total_components": len(self.components),
                "pinned_components": sum(1 for c in self.components if c.pinned),
                "ecosystems": self.hygiene.detected_ecosystems,
                "vulnerabilities_total": len(self.vulnerabilities),
                "vulnerabilities_critical": sum(1 for v in self.vulnerabilities if v.severity == "CRITICAL"),
                "vulnerabilities_high": sum(1 for v in self.vulnerabilities if v.severity == "HIGH"),
                "vulnerabilities_medium": sum(1 for v in self.vulnerabilities if v.severity == "MEDIUM"),
                "vulnerabilities_low": sum(1 for v in self.vulnerabilities if v.severity == "LOW"),
                "actively_exploited_kev": sum(1 for v in self.vulnerabilities if v.cisa_kev),
                "ai_components_total": len(self.ai_bom),
                "bsi_compliant": self.bsi_validation.compliant,
            },
            "components": [c.to_dict() for c in self.components],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "ai_bom": [a.to_dict() for a in self.ai_bom],
            "bsi_validation": self.bsi_validation.to_dict(),
            "hygiene": self.hygiene.to_dict(),
            "recommendations": [r.to_dict() for r in self.recommendations],
            "report_sha256": self.report_sha256,
        }
        if include_sbom:
            data["sbom_cyclonedx"] = self.sbom_cyclonedx
        return data
