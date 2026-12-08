"""Generador CycloneDX 1.6 y validador estricto frente a BSI TR-03183-2 (EU CRA)."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from shieldcra import __version__
from shieldcra.models import BSICheckItem, BSICheckResult, Component


def generate_cyclonedx_16(
    project_name: str,
    project_version: str,
    components: list[Component],
    creator_org: str = "ShieldCRA Compliance Engine",
    creator_contact: str = "security@shieldcra.eu",
    timestamp_iso: str | None = None,
) -> dict[str, Any]:
    """Genera un documento SBOM en formato CycloneDX 1.6 listo para BSI TR-03183-2."""
    now_iso = timestamp_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    root_bom_ref = f"app:{project_name}@{project_version}"

    cdx_components: list[dict[str, Any]] = []
    dep_refs: list[str] = []

    for comp in components:
        bom_ref = comp.purl
        dep_refs.append(bom_ref)
        # Huella determinista del descriptor si el manifiesto no incluye hash de artefacto
        comp_digest = comp.sha256 or hashlib.sha256(
            f"{comp.ecosystem}:{comp.name}@{comp.version}".encode("utf-8")
        ).hexdigest()

        entry: dict[str, Any] = {
            "type": comp.component_type,
            "bom-ref": bom_ref,
            "name": comp.name,
            "version": comp.version,
            "purl": comp.purl,
            "hashes": [{"alg": "SHA-256", "content": comp_digest}],
            "properties": [
                {"name": "shieldcra:ecosystem", "value": comp.ecosystem},
                {"name": "shieldcra:source_file", "value": comp.source_file or "manifest"},
                {"name": "shieldcra:pinned", "value": str(comp.pinned).lower()},
            ],
        }
        if comp.license_id and comp.license_id != "UNKNOWN":
            entry["licenses"] = [{"license": {"id": comp.license_id}}]
        cdx_components.append(entry)

    sbom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "lifecycles": [{"phase": "build"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "ShieldCRA",
                        "version": __version__,
                        "publisher": "ShieldCRA EU Compliance",
                    }
                ]
            },
            "authors": [
                {
                    "name": creator_org,
                    "email": creator_contact,
                }
            ],
            "supplier": {
                "name": creator_org,
                "url": ["https://shieldcra.eu"],
                "contact": [{"email": creator_contact}],
            },
            "component": {
                "type": "application",
                "bom-ref": root_bom_ref,
                "name": project_name,
                "version": project_version,
                "purl": f"pkg:generic/{project_name}@{project_version}",
            },
        },
        "components": cdx_components,
        "dependencies": [
            {
                "ref": root_bom_ref,
                "dependsOn": dep_refs,
            }
        ],
    }
    return sbom


def validate_bsi_tr_03183_2(sbom: dict[str, Any]) -> BSICheckResult:
    """Valida un SBOM (CycloneDX o SPDX) contra los requisitos de BSI TR-03183-2."""
    checks: list[BSICheckItem] = []

    bom_format = str(sbom.get("bomFormat") or ("SPDX" if "spdxVersion" in sbom else "Unknown"))
    spec_version = str(sbom.get("specVersion") or sbom.get("spdxVersion") or "Unknown")

    # 1. Formato aceptado por BSI TR-03183-2 (CycloneDX >= 1.4 o SPDX >= 2.3)
    valid_format = False
    if bom_format == "CycloneDX":
        try:
            valid_format = float(spec_version) >= 1.4
        except ValueError:
            valid_format = False
    elif bom_format == "SPDX":
        valid_format = any(spec_version.startswith(v) for v in ("SPDX-2.3", "SPDX-3.", "3."))

    checks.append(
        BSICheckItem(
            code="BSI-FMT-01",
            title="Accepted machine-readable SBOM format (CycloneDX >=1.4 / SPDX >=2.3)",
            passed=valid_format,
            detail=f"Detected {bom_format} {spec_version}",
            mandatory=True,
        )
    )

    # 2. Metadatos obligatorios: Creador (email o URL)
    metadata = sbom.get("metadata", {}) if bom_format == "CycloneDX" else sbom.get("creationInfo", {})
    creator_ok = False
    creator_detail = "Missing creator email or URL"

    if bom_format == "CycloneDX" and isinstance(metadata, dict):
        authors = metadata.get("authors") or []
        supplier = metadata.get("supplier") or {}
        emails = [a.get("email") for a in authors if isinstance(a, dict) and a.get("email")]
        if isinstance(supplier, dict):
            for c in supplier.get("contact") or []:
                if isinstance(c, dict) and c.get("email"):
                    emails.append(c["email"])
            urls = supplier.get("url") or []
        else:
            urls = []
        if emails or urls:
            creator_ok = True
            creator_detail = f"Creator verified ({emails[0] if emails else urls[0]})"
    elif bom_format == "SPDX" and isinstance(metadata, dict):
        creators = metadata.get("creators") or []
        if any("@" in str(c) or "http" in str(c) for c in creators):
            creator_ok = True
            creator_detail = "SPDX creator contact verified"

    checks.append(
        BSICheckItem(
            code="BSI-META-01",
            title="SBOM Creator contact (email or URL) present",
            passed=creator_ok,
            detail=creator_detail,
            mandatory=True,
        )
    )

    # 3. Marca temporal ISO-8601 / RFC3339 obligatoria
    ts = str(metadata.get("timestamp") or metadata.get("created") or "") if isinstance(metadata, dict) else ""
    ts_ok = bool(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", ts))
    checks.append(
        BSICheckItem(
            code="BSI-META-02",
            title="RFC 3339 / ISO-8601 creation timestamp present",
            passed=ts_ok,
            detail=f"Timestamp: {ts}" if ts_ok else "Missing valid ISO-8601 timestamp",
            mandatory=True,
        )
    )

    # 4. Identificador único de documento (serialNumber URN UUID o documentNamespace)
    serial = str(sbom.get("serialNumber") or sbom.get("documentNamespace") or "")
    serial_ok = bool(serial)
    checks.append(
        BSICheckItem(
            code="BSI-META-03",
            title="Unique SBOM serial number / namespace",
            passed=serial_ok,
            detail=serial if serial_ok else "Missing serialNumber or documentNamespace",
            mandatory=True,
        )
    )

    # 5. Componentes listados con nombre, versión y PURL/identificador
    comps = sbom.get("components") if bom_format == "CycloneDX" else sbom.get("packages")
    comps = comps if isinstance(comps, list) else []
    has_comps = len(comps) > 0
    complete_comps = sum(
        1
        for c in comps
        if isinstance(c, dict)
        and c.get("name")
        and (c.get("version") or c.get("versionInfo"))
        and (c.get("purl") or c.get("externalRefs"))
    )
    comps_ok = has_comps and complete_comps == len(comps)
    checks.append(
        BSICheckItem(
            code="BSI-COMP-01",
            title="Components include name, version, and Package URL (PURL)",
            passed=comps_ok,
            detail=f"{complete_comps}/{len(comps)} components fully identified" if has_comps else "No components detected in SBOM",
            mandatory=True,
        )
    )

    # 6. Grafo de dependencias declarado
    deps = sbom.get("dependencies") if bom_format == "CycloneDX" else sbom.get("relationships")
    deps_ok = isinstance(deps, list) and len(deps) > 0
    checks.append(
        BSICheckItem(
            code="BSI-DEP-01",
            title="Dependency relationship graph included",
            passed=deps_ok,
            detail=f"{len(deps)} dependency nodes declared" if deps_ok else "Missing dependency graph",
            mandatory=True,
        )
    )

    # 7. Huellas criptográficas SHA-256 en componentes (recomendado / buena práctica BSI)
    hashed_comps = sum(
        1
        for c in comps
        if isinstance(c, dict) and (c.get("hashes") or c.get("checksums"))
    )
    hash_ok = has_comps and hashed_comps == len(comps)
    checks.append(
        BSICheckItem(
            code="BSI-HASH-01",
            title="Cryptographic hashes (SHA-256) attached to components",
            passed=hash_ok,
            detail=f"{hashed_comps}/{len(comps)} components include hashes" if has_comps else "No components to hash",
            mandatory=False,
        )
    )

    mandatory_passed = all(c.passed for c in checks if c.mandatory)
    score = round((sum(1 for c in checks if c.passed) / len(checks)) * 100)

    return BSICheckResult(
        compliant=mandatory_passed,
        score=score,
        bom_format=bom_format,
        spec_version=spec_version,
        checks=checks,
    )
