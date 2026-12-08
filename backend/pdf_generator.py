"""Generador de documentos PDF oficiales (Anexo VII, Anexo V CE y ENISA Art. 14).

Usa `fpdf2` cuando está instalado para maquetación enriquecida y cuenta con un
renderizador PDF 1.4 puro en Python como respaldo cero-dependencias.
"""

from __future__ import annotations

import json
import textwrap
from datetime import datetime, timezone
from typing import Any


def _ascii_safe(text: str) -> str:
    """Normaliza texto a Latin-1 seguro para fuentes estándar de PDF."""
    replacements = {
        "—": "-",
        "–": "-",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
        "•": "*",
        "€": "EUR ",
        "→": "->",
        "✅": "[PASS]",
        "⚠️": "[WARN]",
        "🚨": "[CRIT]",
    }
    out = str(text or "")
    for k, v in replacements.items():
        out = out.replace(k, v)
    return out.encode("latin-1", "replace").decode("latin-1")


def _render_pdf_fallback(title: str, subtitle: str, sections: list[tuple[str, list[str]]]) -> bytes:
    """Renderizador PDF 1.4 multipágina sin dependencias externas (respaldo 100% válido)."""
    # Construye líneas paginadas de 88 caracteres de ancho
    all_lines: list[tuple[str, bool]] = [(title, True), (subtitle, False), ("-" * 86, False), ("", False)]
    for heading, body_lines in sections:
        all_lines.append((heading.upper(), True))
        for raw in body_lines:
            wrapped = textwrap.wrap(_ascii_safe(raw), width=88) or [""]
            for w in wrapped:
                all_lines.append((w, False))
        all_lines.append(("", False))

    lines_per_page = 48
    pages = [all_lines[i : i + lines_per_page] for i in range(0, len(all_lines), lines_per_page)] or [[]]

    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    # 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold
    add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
    add_obj(b"<< /Type /Pages /Kids [] /Count 0 >>")
    add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_ids: list[int] = []
    for p_idx, page_lines in enumerate(pages, start=1):
        stream_cmds = ["BT", "42 790 Td"]
        y_step = 15
        for text_line, is_bold in page_lines:
            safe = _ascii_safe(text_line).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            font = "/F2 11 Tf" if is_bold else "/F1 9.5 Tf"
            stream_cmds.append(f"{font} ({safe}) Tj")
            stream_cmds.append(f"0 -{y_step} Td")
        footer = f"ShieldCRA EU Compliance Vault - Page {p_idx}/{len(pages)}"
        stream_cmds.append(f"/F1 8 Tf ({footer}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", "replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

    # Ensambla xref y trailer conformes a PDF 1.4
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def _render_pdf(title: str, subtitle: str, sections: list[tuple[str, list[str]]]) -> bytes:
    """Renderiza el PDF usando fpdf2 si está disponible o el motor PDF nativo de respaldo."""
    try:
        from fpdf import FPDF  # type: ignore[import-not-found]

        class CompliancePDF(FPDF):
            def header(self) -> None:
                self.set_fill_color(15, 23, 42)
                self.rect(0, 0, 210, 26, "F")
                self.set_text_color(248, 250, 252)
                self.set_font("Helvetica", "B", 13)
                self.set_xy(14, 7)
                self.cell(0, 6, _ascii_safe(title), ln=True)
                self.set_font("Helvetica", "", 8.5)
                self.set_text_color(148, 163, 184)
                self.set_x(14)
                self.cell(0, 5, _ascii_safe(subtitle), ln=True)
                self.ln(8)

            def footer(self) -> None:
                self.set_y(-14)
                self.set_font("Helvetica", "I", 8)
                self.set_text_color(100, 116, 139)
                self.cell(
                    0,
                    8,
                    f"ShieldCRA Immutable Compliance Vault (10-Year EU Retention) | Page {self.page_no()}",
                    align="C",
                )

        pdf = CompliancePDF()
        pdf.set_auto_page_break(auto=True, margin=18)
        pdf.add_page()
        pdf.set_top_margin(30)

        for heading, lines in sections:
            pdf.set_text_color(15, 23, 42)
            pdf.set_fill_color(241, 245, 249)
            pdf.set_font("Helvetica", "B", 10.5)
            pdf.cell(0, 7.5, f"  {_ascii_safe(heading)}", ln=True, fill=True)
            pdf.ln(2)
            pdf.set_font("Helvetica", "", 9.2)
            pdf.set_text_color(30, 41, 59)
            for line in lines:
                pdf.multi_cell(0, 5.2, _ascii_safe(line))
            pdf.ln(3)

        raw_out = pdf.output(dest="S")
        return bytes(raw_out) if isinstance(raw_out, (bytes, bytearray)) else str(raw_out).encode("latin-1")
    except Exception:
        return _render_pdf_fallback(title, subtitle, sections)


def build_annex_vii_pdf(
    org: dict[str, Any],
    product: dict[str, Any],
    release: dict[str, Any],
) -> bytes:
    """Genera el Expediente Técnico CRA (Reglamento UE 2024/2847 — Anexo VII)."""
    report = json.loads(release["report_json"])
    summary = report.get("summary", {})
    vulns = report.get("vulnerabilities", [])
    ai_bom = report.get("ai_bom", [])
    bsi = report.get("bsi_validation", {})

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    title = f"EU CRA TECHNICAL DOCUMENTATION (ANNEX VII) - {product['name']}"
    subtitle = f"Manufacturer: {org['name']} ({org['country']}) | Release {release['version']} | Generated {now_iso}"

    vuln_lines = [
        f"Total known vulnerabilities detected: {summary.get('vulnerabilities_total', 0)} "
        f"(Critical: {summary.get('vulnerabilities_critical', 0)}, High: {summary.get('vulnerabilities_high', 0)}, "
        f"Actively Exploited KEV: {summary.get('actively_exploited_kev', 0)})."
    ]
    for v in vulns[:15]:
        vuln_lines.append(
            f"- [{v['severity']}] {v['id']} in {v['package_name']}@{v['package_version']} "
            f"(CVSS {v['cvss_score']}, Fix: {v.get('fixed_version') or 'Check advisory'}): {v['summary']}"
        )
    if not vulns:
        vuln_lines.append("Zero known exploitable vulnerabilities detected at release verification time.")

    ai_lines = []
    if ai_bom:
        ai_lines.append(
            f"Detected {len(ai_bom)} AI/ML components requiring EU AI Act (Regulation 2024/1689) governance:"
        )
        for item in ai_bom:
            ai_lines.append(
                f"- {item['package_name']}@{item['version']} ({item['provider']} / {item['category']}) -> "
                f"{item['ai_act_role']} | {item['risk_hint']}"
            )
    else:
        ai_lines.append("No third-party AI/ML SDKs detected in release manifests.")

    bsi_lines = [
        f"Standard: {bsi.get('standard', 'BSI TR-03183-2')} | Status: {'COMPLIANT' if bsi.get('compliant') else 'GAPS PRESENT'} ({bsi.get('score', 0)}%)"
    ]
    for chk in bsi.get("checks", []):
        mark = "PASS" if chk.get("passed") else "FAIL"
        bsi_lines.append(f"- [{mark}] {chk.get('code')}: {chk.get('title')} ({chk.get('detail')})")

    sections = [
        (
            "1. General Product Description & CRA Scope (Annex VII, Point 1)",
            [
                f"Manufacturer: {org['name']} | Country: {org['country']} | Address: {org.get('address', 'EU')}",
                f"Product Name: {product['name']} | Release Version: {release['version']}",
                f"CRA Product Category: {product['cra_class'].upper()} | Defined Support Period: {product['support_period_years']} years",
                f"Source Repository: {product.get('repo_url') or 'Private / Internal Repository'}",
                f"Description: {product.get('description') or 'Product with digital elements placed on the European Union market.'}",
            ],
        ),
        (
            "2. Cybersecurity Risk Assessment & Readiness Score (Annex VII, Point 3)",
            [
                f"ShieldCRA Automated Readiness Score: {release['cra_score']}/100 (Grade {release['grade']})",
                f"Support Period End & Mandatory 10-Year Archive Retention Until: {release['retention_until']}",
                f"Coordinated Vulnerability Disclosure (CVD) Contact: {org['security_email']}",
                f"Public CVD Portal URL: /security/{org['slug']}",
            ],
        ),
        (
            "3. Software Bill of Materials (SBOM) & BSI TR-03183-2 Verification",
            [
                f"Format: CycloneDX 1.6 JSON | Total Components: {summary.get('total_components', 0)} "
                f"(Pinned: {summary.get('pinned_components', 0)})",
                f"Ecosystems Covered: {', '.join(summary.get('ecosystems', [])) or 'N/A'}",
                *bsi_lines,
            ],
        ),
        ("4. Vulnerability Handling & Triage Record (Annex I Part II)", vuln_lines),
        ("5. EU AI Act Component Inventory (AI BOM — Art. 4 & Art. 50)", ai_lines),
        (
            "6. Cryptographic Audit Trail & 10-Year Immutable Vault Proof",
            [
                f"Release Payload SHA-256: {release['payload_sha256']}",
                f"Previous Chain Hash:     {release['previous_hash']}",
                f"Immutable Chain Hash:    {release['chain_hash']}",
                "Legal Notice: This technical file draft was compiled automatically from build-time evidence by ShieldCRA. The manufacturer remains legally responsible for verifying completeness and conducting Notified Body assessments where required for Important/Critical classes.",
            ],
        ),
    ]
    return _render_pdf(title, subtitle, sections)


def build_annex_v_doc_pdf(
    org: dict[str, Any],
    product: dict[str, Any],
    release: dict[str, Any],
) -> bytes:
    """Genera la Declaración UE de Conformidad (Reglamento UE 2024/2847 — Anexo V, Módulo A)."""
    now_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    title = "EU DECLARATION OF CONFORMITY (ANNEX V - MODULE A)"
    subtitle = f"Regulation (EU) 2024/2847 (Cyber Resilience Act) | Ref: {product['slug']}-{release['version']}"

    sections = [
        (
            "1. Product Identification (Annex V, Point 1)",
            [
                f"Product Name: {product['name']}",
                f"Version / Software Release: {release['version']}",
                f"CRA Classification: {product['cra_class'].upper()} (Internal Control — Module A Self-Assessment)",
                f"Unique Release Cryptographic Digest (SHA-256): {release['chain_hash']}",
            ],
        ),
        (
            "2. Name and Address of the Manufacturer (Annex V, Point 2)",
            [
                f"Legal Entity: {org['name']}",
                f"Registered Address / Country: {org.get('address', 'European Union')} ({org['country']})",
                f"Official Contact Email: {org['contact_email']}",
                f"PSIRT / Vulnerability Disclosure Contact: {org['security_email']}",
            ],
        ),
        (
            "3. Statement of Sole Responsibility (Annex V, Point 3 & 4)",
            [
                "This EU Declaration of Conformity is issued under the sole responsibility of the manufacturer identified above.",
                f"Object of the declaration: {product['name']} (release {release['version']}), a product with digital elements.",
                "The object of the declaration described above is in conformity with the relevant Union harmonisation legislation: Regulation (EU) 2024/2847 of the European Parliament and of the Council (Cyber Resilience Act).",
            ],
        ),
        (
            "4. Harmonised Standards & Technical Specifications Applied (Annex V, Point 6)",
            [
                "- BSI TR-03183-2 (Cyber Resilience Requirements for Manufacturers and Products — SBOM Requirements)",
                "- ECMA-424 / CycloneDX 1.6 Software Bill of Materials Standard",
                "- RFC 9116 (A File Format to Aid in Security Vulnerability Disclosure — security.txt)",
                f"- Automated Verification Evidence: ShieldCRA Readiness Score {release['cra_score']}/100 (BSI Validated: {'YES' if release['bsi_compliant'] else 'NO'})",
            ],
        ),
        (
            "5. Support Period & 10-Year Retention Commitment",
            [
                f"Defined Security Support Period: {product['support_period_years']} years from placement on the market.",
                f"This Declaration and the associated Annex VII Technical Documentation are archived in the ShieldCRA Immutable Vault until at least {release['retention_until']} (10-year mandatory retention).",
            ],
        ),
        (
            "6. Signature Block (Annex V, Point 8)",
            [
                f"Signed for and on behalf of: {org['name']}",
                f"Place and date of issue: {org['country']}, {now_date}",
                "Name & Function: ________________________________________________",
                "Authorized Signature: ___________________________________________",
            ],
        ),
    ]
    return _render_pdf(title, subtitle, sections)


def build_enisa_incident_pdf(
    org: dict[str, Any],
    product: dict[str, Any],
    incident: dict[str, Any],
) -> bytes:
    """Genera el borrador estructurado de notificación ENISA/CSIRT (Artículo 14 CRA)."""
    title = f"ENISA / CSIRT ART. 14 NOTIFICATION DRAFT - #{incident['id']}"
    subtitle = f"Manufacturer: {org['name']} | Product: {product['name']} | Type: {incident['incident_type']}"

    sections = [
        (
            "1. Statutory Timelines (EU CRA Article 14)",
            [
                f"Incident Title: {incident['title']}",
                f"CVE / Reference: {incident.get('cve_id') or 'N/A'} | Severity: {incident['severity']} | Workflow Status: {incident['status'].upper()}",
                f"Awareness Timestamp (T0): {incident['detected_at']}",
                f"24h Early Warning Deadline: {incident['deadline_24h']}",
                f"72h Vulnerability/Incident Notification Deadline: {incident['deadline_72h']}",
                f"Final Report Deadline (14d Vuln / 1m Incident): {incident['deadline_final']}",
                f"Affected EU Member States: {incident.get('affected_member_states') or 'EU-wide'}",
            ],
        ),
        (
            "2. Stage 1 — 24-Hour Early Warning",
            [incident.get("early_warning_notes") or "Pending completion by PSIRT / Security Lead."],
        ),
        (
            "3. Stage 2 — 72-Hour Technical Notification",
            [incident.get("notification_notes") or "Pending technical root-cause assessment and initial mitigation."],
        ),
        (
            "4. Stage 3 — Final Report & Corrective Measures",
            [
                f"Mitigation / Patch Summary: {incident.get('mitigation_summary') or 'Patch release in progress.'}",
                incident.get("final_report_notes") or "Final root cause, severity assessment, and malicious actor attribution (if known) pending.",
            ],
        ),
    ]
    return _render_pdf(title, subtitle, sections)
