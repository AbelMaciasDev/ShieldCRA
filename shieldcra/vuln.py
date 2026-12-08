"""Motor de consulta de vulnerabilidades (OSV.dev en vivo + base heurística offline)."""

from __future__ import annotations

import re
from typing import Any

import requests

from shieldcra.models import Component, Vulnerability

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

# Ecosistemas soportados directamente por la API pública de OSV.dev
OSV_ECOSYSTEMS = {"PyPI", "npm", "Maven", "Go", "crates.io", "Pub", "Packagist"}

# Base curada de CVEs célebres/frecuentes para garantizar detección fiable en modo offline o pruebas
OFFLINE_KNOWN_CVES: list[dict[str, Any]] = [
    {
        "ecosystem": "Maven",
        "package": "org.apache.logging.log4j:log4j-core",
        "max_vulnerable": "2.17.0",
        "id": "CVE-2021-44228",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "cisa_kev": True,
        "fixed": "2.17.1",
        "summary": "Log4Shell remote code execution via JNDI lookup in Apache Log4j2.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
    },
    {
        "ecosystem": "Maven",
        "package": "org.springframework:spring-core",
        "max_vulnerable": "5.3.17",
        "id": "CVE-2022-22965",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cisa_kev": True,
        "fixed": "5.3.18",
        "summary": "Spring4Shell remote code execution via data binding on JDK 9+.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-22965",
    },
    {
        "ecosystem": "PyPI",
        "package": "pyyaml",
        "max_vulnerable": "5.3.1",
        "id": "CVE-2020-14343",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cisa_kev": False,
        "fixed": "5.4",
        "summary": "Arbitrary code execution when processing untrusted YAML with full_load.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-14343",
    },
    {
        "ecosystem": "PyPI",
        "package": "pillow",
        "max_vulnerable": "10.2.0",
        "id": "CVE-2024-28219",
        "severity": "HIGH",
        "cvss": 8.1,
        "cisa_kev": False,
        "fixed": "10.3.0",
        "summary": "Buffer overflow in _imagingcms.c when handling malformed ICC profiles.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-28219",
    },
    {
        "ecosystem": "PyPI",
        "package": "jinja2",
        "max_vulnerable": "3.1.4",
        "id": "CVE-2024-56326",
        "severity": "HIGH",
        "cvss": 7.5,
        "cisa_kev": False,
        "fixed": "3.1.5",
        "summary": "Sandbox breakout via indirect calls to str.format in Jinja2 templates.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-56326",
    },
    {
        "ecosystem": "PyPI",
        "package": "requests",
        "max_vulnerable": "2.32.1",
        "id": "CVE-2024-35195",
        "severity": "MEDIUM",
        "cvss": 5.6,
        "cisa_kev": False,
        "fixed": "2.32.2",
        "summary": "TLS certificate verification bypass on subsequent requests reusing Session.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-35195",
    },
    {
        "ecosystem": "PyPI",
        "package": "urllib3",
        "max_vulnerable": "2.2.1",
        "id": "CVE-2024-37891",
        "severity": "MEDIUM",
        "cvss": 5.9,
        "cisa_kev": False,
        "fixed": "2.2.2",
        "summary": "Proxy-Authorization header not stripped on cross-origin HTTP redirects.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-37891",
    },
    {
        "ecosystem": "PyPI",
        "package": "starlette",
        "max_vulnerable": "0.39.2",
        "id": "CVE-2024-47874",
        "severity": "HIGH",
        "cvss": 7.5,
        "cisa_kev": False,
        "fixed": "0.40.0",
        "summary": "Denial of service via unbounded multipart form field memory consumption.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-47874",
    },
    {
        "ecosystem": "PyPI",
        "package": "cryptography",
        "max_vulnerable": "42.0.7",
        "id": "CVE-2024-26130",
        "severity": "HIGH",
        "cvss": 7.5,
        "cisa_kev": False,
        "fixed": "42.0.8",
        "summary": "NULL pointer dereference in PKCS12 serialization leading to crash/DoS.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-26130",
    },
    {
        "ecosystem": "npm",
        "package": "lodash",
        "max_vulnerable": "4.17.20",
        "id": "CVE-2021-23337",
        "severity": "HIGH",
        "cvss": 7.2,
        "cisa_kev": False,
        "fixed": "4.17.21",
        "summary": "Command injection vulnerability in lodash template function.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    },
    {
        "ecosystem": "npm",
        "package": "axios",
        "max_vulnerable": "1.7.3",
        "id": "CVE-2024-39338",
        "severity": "HIGH",
        "cvss": 7.5,
        "cisa_kev": False,
        "fixed": "1.7.4",
        "summary": "Server-Side Request Forgery (SSRF) via unexpected protocol-relative URLs.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-39338",
    },
    {
        "ecosystem": "npm",
        "package": "express",
        "max_vulnerable": "4.19.2",
        "id": "CVE-2024-43796",
        "severity": "MEDIUM",
        "cvss": 6.1,
        "cisa_kev": False,
        "fixed": "4.20.0",
        "summary": "Cross-Site Scripting (XSS) via untrusted input passed to res.redirect().",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-43796",
    },
    {
        "ecosystem": "npm",
        "package": "next",
        "max_vulnerable": "14.2.24",
        "id": "CVE-2025-29927",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "cisa_kev": True,
        "fixed": "14.2.25",
        "summary": "Authorization bypass in Next.js middleware via x-middleware-subrequest header.",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-29927",
    },
]


def _parse_semver_tuple(ver: str) -> tuple[int, ...]:
    """Convierte una cadena de versión en tupla numérica comparable."""
    nums = [int(x) for x in re.findall(r"\d+", ver or "")]
    return tuple(nums[:4]) if nums else (0,)


def _is_version_lte(current: str, threshold: str) -> bool:
    """Devuelve True si la versión actual es menor o igual que el umbral vulnerable."""
    if not current or current in {"0.0.0-unpinned", "managed", "latest", "unknown"}:
        return False
    a = _parse_semver_tuple(current)
    b = _parse_semver_tuple(threshold)
    max_len = max(len(a), len(b))
    a_pad = a + (0,) * (max_len - len(a))
    b_pad = b + (0,) * (max_len - len(b))
    return a_pad <= b_pad


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _scan_offline_baseline(components: list[Component]) -> list[Vulnerability]:
    """Evalúa dependencias frente a la base curada local de CVEs conocidos."""
    found: list[Vulnerability] = []
    for comp in components:
        for rule in OFFLINE_KNOWN_CVES:
            if (
                comp.ecosystem.lower() == rule["ecosystem"].lower()
                and comp.name.lower() == rule["package"].lower()
                and _is_version_lte(comp.version, rule["max_vulnerable"])
            ):
                found.append(
                    Vulnerability(
                        id=rule["id"],
                        package_name=comp.name,
                        package_version=comp.version,
                        ecosystem=comp.ecosystem,
                        severity=rule["severity"],
                        cvss_score=float(rule["cvss"]),
                        summary=rule["summary"],
                        fixed_version=rule["fixed"],
                        cisa_kev=bool(rule["cisa_kev"]),
                        reference_url=rule["url"],
                        source="ShieldCRA Offline Intel",
                    )
                )
    return found


def _parse_osv_detail(vuln_json: dict[str, Any], comp: Component) -> Vulnerability:
    """Normaliza un objeto de vulnerabilidad devuelto por OSV.dev."""
    vuln_id = str(vuln_json.get("id") or "OSV-UNKNOWN")
    aliases = vuln_json.get("aliases") or []
    cve_id = next((a for a in aliases if str(a).startswith("CVE-")), vuln_id)

    summary = str(vuln_json.get("summary") or vuln_json.get("details") or "Known security vulnerability")
    summary = summary.strip().splitlines()[0][:240]

    # Intenta extraer severidad de database_specific o vector CVSS
    db_spec = vuln_json.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "").upper()
    cvss = 5.5
    if raw_sev == "CRITICAL":
        cvss = 9.4
    elif raw_sev == "HIGH":
        cvss = 7.8
    elif raw_sev == "MODERATE" or raw_sev == "MEDIUM":
        raw_sev = "MEDIUM"
        cvss = 5.5
    elif raw_sev == "LOW":
        cvss = 3.1
    else:
        raw_sev = _severity_from_cvss(cvss)

    fixed_version = ""
    for aff in vuln_json.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixed_version = str(ev["fixed"])
                    break
            if fixed_version:
                break

    refs = vuln_json.get("references") or []
    ref_url = str(refs[0].get("url")) if refs and isinstance(refs[0], dict) else f"https://osv.dev/vulnerability/{vuln_id}"

    return Vulnerability(
        id=cve_id,
        package_name=comp.name,
        package_version=comp.version,
        ecosystem=comp.ecosystem,
        severity=raw_sev,
        cvss_score=cvss,
        summary=summary,
        fixed_version=fixed_version,
        cisa_kev=False,
        reference_url=ref_url,
        source="OSV.dev",
    )


def scan_vulnerabilities(
    components: list[Component],
    online: bool = True,
    timeout_seconds: float = 4.0,
) -> list[Vulnerability]:
    """Consulta vulnerabilidades en OSV.dev y complementa con inteligencia local de CVEs."""
    results: dict[tuple[str, str], Vulnerability] = {}

    # 1. Base local inmediata (siempre activa, aporta flags CISA KEV verificados)
    for v in _scan_offline_baseline(components):
        results[(v.id, v.package_name.lower())] = v

    if not online:
        return sorted(results.values(), key=lambda x: (-x.cvss_score, x.id))

    # 2. Consulta batch a OSV.dev para dependencias con versión resoluble
    query_targets: list[Component] = [
        c
        for c in components
        if c.ecosystem in OSV_ECOSYSTEMS
        and c.version
        and c.version not in {"0.0.0-unpinned", "managed", "latest", "unknown"}
    ][:120]

    if not query_targets:
        return sorted(results.values(), key=lambda x: (-x.cvss_score, x.id))

    payload = {
        "queries": [
            {
                "version": c.version,
                "package": {"name": c.name, "ecosystem": c.ecosystem},
            }
            for c in query_targets
        ]
    }

    try:
        resp = requests.post(OSV_BATCH_URL, json=payload, timeout=timeout_seconds)
        if resp.status_code != 200:
            return sorted(results.values(), key=lambda x: (-x.cvss_score, x.id))
        batch_data = resp.json().get("results") or []

        # Limita consultas de detalle para mantener respuesta web ultra rápida
        detail_budget = 12
        for comp, item in zip(query_targets, batch_data):
            vulns = item.get("vulns") or []
            for v_stub in vulns[:3]:
                vid = str(v_stub.get("id") or "")
                if not vid:
                    continue
                if detail_budget > 0:
                    detail_budget -= 1
                    try:
                        d_resp = requests.get(
                            OSV_VULN_URL.format(vuln_id=vid), timeout=timeout_seconds
                        )
                        if d_resp.status_code == 200:
                            parsed = _parse_osv_detail(d_resp.json(), comp)
                            key = (parsed.id, comp.name.lower())
                            if key not in results:
                                results[key] = parsed
                            continue
                    except Exception:
                        pass
                # Respaldo con los datos mínimos del stub si se agota el presupuesto
                key = (vid, comp.name.lower())
                if key not in results:
                    results[key] = Vulnerability(
                        id=vid,
                        package_name=comp.name,
                        package_version=comp.version,
                        ecosystem=comp.ecosystem,
                        severity="MEDIUM",
                        cvss_score=6.0,
                        summary=f"Security advisory {vid} affecting {comp.name} {comp.version}.",
                        reference_url=f"https://osv.dev/vulnerability/{vid}",
                        source="OSV.dev",
                    )
    except Exception:
        # En entornos sin red o con timeout se devuelven limpiamente los hallazgos locales
        pass

    return sorted(results.values(), key=lambda x: (-x.cvss_score, x.id))
