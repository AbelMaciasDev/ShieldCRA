"""Datos demo realistas pre-cargados para explorar ShieldCRA en 1 clic."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from backend.auth import generate_api_key, hash_password
from backend.database import db
from shieldcra.scanner import scan_files

DEMO_EMAIL = "demo@shieldcra.eu"
DEMO_PASSWORD = "ShieldCRA2026!"

# Manifiestos de muestra que también alimentan el escáner público en 1 clic
SAMPLE_REPOS: dict[str, dict[str, object]] = {
    "iot-edge-gateway": {
        "label": "IoT Edge Gateway (Python + Docker + AI)",
        "project_name": "NordicEdge-Gateway",
        "version": "v2.4.1",
        "files": {
            "requirements.txt": "\n".join(
                [
                    "fastapi==0.115.0",
                    "uvicorn==0.30.6",
                    "pydantic==2.9.2",
                    "starlette==0.38.6",
                    "cryptography==42.0.5",
                    "requests==2.31.0",
                    "pyyaml==5.3.1",
                    "onnxruntime==1.19.2",
                    "google-genai==0.8.0",
                ]
            ),
            "Dockerfile": "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD [\"uvicorn\", \"main:app\"]\n",
            "LICENSE": "Proprietary Commercial License",
            ".github/workflows/ci.yml": "name: CI\non: [push]\n",
        },
    },
    "saas-ai-copilot": {
        "label": "B2B SaaS AI Copilot (Next.js + Node + OpenAI)",
        "project_name": "EuroFin-AI-Web",
        "version": "v1.8.0",
        "files": {
            "package.json": json.dumps(
                {
                    "name": "eurofin-ai-web",
                    "version": "1.8.0",
                    "dependencies": {
                        "next": "14.2.20",
                        "react": "18.3.1",
                        "axios": "1.7.2",
                        "openai": "^4.67.0",
                        "langchain": "^0.3.1",
                        "lodash": "4.17.20",
                    },
                },
                indent=2,
            ),
            "SECURITY.md": "# Security Policy\nReport flaws to security@eurofin.eu\n",
            "LICENSE": "MIT License",
        },
    },
    "hardened-spring-api": {
        "label": "Hardened EU Microservice (Java Spring + SBOM)",
        "project_name": "Helvetia-Pay-Core",
        "version": "v3.2.0",
        "files": {
            "pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.3.5</version></parent>
  <dependencies>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.3.5</version></dependency>
    <dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.7.4</version></dependency>
    <dependency><groupId>com.stripe</groupId><artifactId>stripe-java</artifactId><version>26.10.0</version></dependency>
  </dependencies>
</project>""",
            "SECURITY.md": "# Security Policy\n",
            ".well-known/security.txt": "Contact: mailto:security@helvetiapay.eu\nExpires: 2028-12-31T00:00:00Z\n",
            "LICENSE": "Apache-2.0",
            ".github/workflows/release.yml": "name: Release\n",
            "sbom.cdx.json": "{}",
            "package-lock.json": '{"lockfileVersion": 3, "packages": {}}',
        },
    },
}


def compute_chain_hash(previous_hash: str, payload_sha256: str, version: str, created_at: str) -> str:
    """Calcula el hash encadenado SHA-256 para la bóveda inmutable de 10 años."""
    raw = f"{previous_hash}|{payload_sha256}|{version}|{created_at}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def seed_demo_data() -> None:
    """Crea la organización demo europea si la base de datos está vacía."""
    existing = db.fetch_one("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,))
    if existing:
        return

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    _, api_key_hash, api_key_prefix = generate_api_key()

    org_id = db.execute_insert(
        """
        INSERT INTO organizations (name, slug, country, address, contact_email, security_email, plan, api_key_hash, api_key_prefix, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "NordicEdge IoT GmbH",
            "nordicedge-iot",
            "DE",
            "Friedrichstrasse 114, 10117 Berlin, Germany",
            DEMO_EMAIL,
            "psirt@nordicedge-iot.eu",
            "growth",
            api_key_hash,
            api_key_prefix,
            now_iso,
        ),
    )

    db.execute_insert(
        """
        INSERT INTO users (org_id, email, full_name, role, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (org_id, DEMO_EMAIL, "Lukas Weber (CTO)", "owner", hash_password(DEMO_PASSWORD), now_iso),
    )

    # Crea 3 productos europeos realistas
    p1_id = db.execute_insert(
        """
        INSERT INTO products (org_id, name, slug, repo_url, cra_class, support_period_years, ai_system_flag, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            "NordicEdge Gateway Firmware",
            "nordicedge-gateway",
            "https://github.com/nordicedge/edge-gateway",
            "important_class_1",
            7,
            1,
            "Industrial IoT edge controller with local ONNX anomaly detection and Gemini diagnostic copilot.",
            now_iso,
        ),
    )
    p2_id = db.execute_insert(
        """
        INSERT INTO products (org_id, name, slug, repo_url, cra_class, support_period_years, ai_system_flag, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            "EuroFin AI Portal",
            "eurofin-ai-portal",
            "https://github.com/nordicedge/eurofin-ai-portal",
            "default",
            5,
            1,
            "Customer-facing web portal with AI assistant subject to EU AI Act Art. 50 transparency.",
            now_iso,
        ),
    )
    p3_id = db.execute_insert(
        """
        INSERT INTO products (org_id, name, slug, repo_url, cra_class, support_period_years, ai_system_flag, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            "Helvetia Telemetry Core",
            "helvetia-telemetry-core",
            "https://github.com/nordicedge/telemetry-core",
            "default",
            5,
            0,
            "Hardened Java Spring Boot ingestion engine with signed CycloneDX SBOMs.",
            now_iso,
        ),
    )

    # Archiva releases encadenados con SHA-256 reales (offline=True para arranque instantáneo)
    seed_specs = [
        (p1_id, "iot-edge-gateway", "v2.4.0", now - timedelta(days=12)),
        (p2_id, "saas-ai-copilot", "v1.8.0", now - timedelta(days=5)),
        (p3_id, "hardened-spring-api", "v3.2.0", now - timedelta(days=1)),
    ]

    previous_hash = "0" * 64
    for prod_id, sample_key, rel_ver, rel_dt in seed_specs:
        sample = SAMPLE_REPOS[sample_key]
        rep = scan_files(
            files_map=sample["files"],  # type: ignore[arg-type]
            project_name=str(sample["project_name"]),
            project_version=rel_ver,
            source_type="ci_pipeline",
            source_ref=f"github-actions:{rel_ver}",
            creator_org="NordicEdge IoT GmbH",
            creator_contact="psirt@nordicedge-iot.eu",
            online_vuln_lookup=False,
        )
        rep_dict = rep.to_dict(include_sbom=False)
        sbom_str = json.dumps(rep.sbom_cyclonedx)
        rep_str = json.dumps(rep_dict)
        created_iso = rel_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        retention_iso = (rel_dt + timedelta(days=3652)).strftime("%Y-%m-%d")
        chain_hash = compute_chain_hash(previous_hash, rep.report_sha256, rel_ver, created_iso)

        db.execute_insert(
            """
            INSERT INTO releases (
                product_id, org_id, version, cra_score, grade, components_count,
                vuln_critical, vuln_high, ai_components_count, bsi_compliant,
                sbom_json, report_json, payload_sha256, previous_hash, chain_hash,
                retention_until, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                prod_id,
                org_id,
                rel_ver,
                rep.cra_score,
                rep.grade,
                len(rep.components),
                rep_dict["summary"]["vulnerabilities_critical"],
                rep_dict["summary"]["vulnerabilities_high"],
                len(rep.ai_bom),
                1 if rep.bsi_validation.compliant else 0,
                sbom_str,
                rep_str,
                rep.report_sha256,
                previous_hash,
                chain_hash,
                retention_iso,
                created_iso,
            ),
        )
        previous_hash = chain_hash

    # Incidente activo ENISA Art. 14 con cuenta atrás real en curso (detectado hace 5 horas)
    detected_dt = now - timedelta(hours=5)
    db.execute_insert(
        """
        INSERT INTO enisa_incidents (
            org_id, product_id, title, incident_type, cve_id, severity, status,
            detected_at, deadline_24h, deadline_72h, deadline_final,
            early_warning_notes, affected_member_states, mitigation_summary, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            p2_id,
            "Active exploitation attempt targeting Next.js middleware bypass (CVE-2025-29927)",
            "actively_exploited_vuln",
            "CVE-2025-29927",
            "CRITICAL",
            "open",
            detected_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            (detected_dt + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (detected_dt + timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (detected_dt + timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "WAF rule deployed to block external x-middleware-subrequest headers; patch v1.8.1 scheduled for release.",
            "DE, ES, FR, NL",
            "Upgrading Next.js to 14.2.25 and stripping untrusted internal headers at reverse proxy.",
            detected_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )

    # Reportes CVD entrantes desde el portal público
    db.execute_insert(
        """
        INSERT INTO cvd_reports (
            org_id, reporter_name, reporter_email, affected_product,
            severity, title, description, status, tracking_code, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org_id,
            "Elena Kowalski (Independent Researcher)",
            "elena.sec@proton.me",
            "NordicEdge Gateway Firmware v2.4.0",
            "HIGH",
            "Unsafe YAML deserialization in local provisioning import",
            "PyYAML 5.3.1 allows arbitrary Python object instantiation when parsing crafted gateway profiles.",
            "triaged",
            "CVD-2026-9041",
            (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )
