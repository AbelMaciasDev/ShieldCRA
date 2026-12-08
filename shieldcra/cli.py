"""Interfaz de línea de comandos (CLI) de ShieldCRA para desarrolladores y CI/CD."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
import requests
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from shieldcra import __version__
from shieldcra.sbom import validate_bsi_tr_03183_2
from shieldcra.scanner import format_pr_markdown, scan_directory, scan_github_repo

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="shieldcra")
def main() -> None:
    """ShieldCRA — EU Cyber Resilience Act (CRA) & EU AI Act Compliance CLI."""


@main.command()
@click.argument("path", default=".", required=False)
@click.option("--github", "github_url", default=None, help="Escanea un repositorio público de GitHub (ej. owner/repo).")
@click.option("--project-name", default=None, help="Nombre del producto en el SBOM.")
@click.option("--version", "project_version", default="1.0.0", help="Versión del release.")
@click.option("--sbom-out", default=None, help="Ruta donde guardar el SBOM CycloneDX 1.6 generado.")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["table", "json", "markdown"], case_sensitive=False),
    default="table",
    help="Formato de salida del informe.",
)
@click.option("--fail-under", type=int, default=0, help="Devuelve código de error si el CRA Score es inferior a este umbral.")
@click.option("--offline", is_flag=True, default=False, help="Desactiva consultas online a OSV.dev.")
def scan(
    path: str,
    github_url: str | None,
    project_name: str | None,
    project_version: str,
    sbom_out: str | None,
    output_format: str,
    fail_under: int,
    offline: bool,
) -> None:
    """Escanea un proyecto local o un repositorio de GitHub y evalúa preparación EU CRA + AI Act."""
    try:
        if github_url:
            report = scan_github_repo(github_url, online_vuln_lookup=not offline)
        else:
            report = scan_directory(
                root_path=path,
                project_name=project_name,
                project_version=project_version,
                online_vuln_lookup=not offline,
            )
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(2)

    if sbom_out:
        out_path = Path(sbom_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report.sbom_cyclonedx, indent=2), encoding="utf-8")

    if output_format == "json":
        click.echo(json.dumps(report.to_dict(include_sbom=True), indent=2))
    elif output_format == "markdown":
        click.echo(format_pr_markdown(report))
    else:
        _render_rich_report(report, sbom_out)

    if fail_under > 0 and report.cra_score < fail_under:
        console.print(
            f"[bold red]CI Gate Failed:[/bold red] CRA Score {report.cra_score} < {fail_under}"
        )
        sys.exit(1)


@main.command("check-bsi")
@click.argument("sbom_path", type=click.Path(exists=True))
def check_bsi(sbom_path: str) -> None:
    """Valida un archivo SBOM CycloneDX o SPDX existente frente a BSI TR-03183-2."""
    raw = Path(sbom_path).read_text(encoding="utf-8")
    data = json.loads(raw)
    result = validate_bsi_tr_03183_2(data)

    table = Table(title=f"BSI TR-03183-2 Validation — {sbom_path}")
    table.add_column("Code", style="cyan")
    table.add_column("Requirement")
    table.add_column("Status")
    table.add_column("Detail", style="dim")

    for chk in result.checks:
        status = "[green]PASS[/green]" if chk.passed else "[red]FAIL[/red]"
        table.add_row(chk.code, chk.title, status, chk.detail)

    console.print(table)
    if not result.compliant:
        sys.exit(1)


@main.command()
@click.argument("path", default=".", required=False)
@click.option("--api-url", required=True, help="URL base de la instancia ShieldCRA (ej. https://app.shieldcra.eu).")
@click.option("--api-key", required=True, help="API Key de CI/CD de ShieldCRA.")
@click.option("--product-id", required=True, type=int, help="ID del producto registrado en ShieldCRA.")
@click.option("--version", "release_version", required=True, help="Etiqueta semántica del release (ej. v1.4.0).")
@click.option("--offline", is_flag=True, default=False, help="Usa solo base offline para CVEs.")
def upload(
    path: str,
    api_url: str,
    api_key: str,
    product_id: int,
    release_version: str,
    offline: bool,
) -> None:
    """Escanea el proyecto y archiva el release firmado SHA-256 en la Bóveda de 10 años de ShieldCRA."""
    report = scan_directory(path, project_version=release_version, online_vuln_lookup=not offline)
    endpoint = f"{api_url.rstrip('/')}/api/v1/ci/releases"
    resp = requests.post(
        endpoint,
        headers={"X-API-Key": api_key},
        json={
            "product_id": product_id,
            "version": release_version,
            "report": report.to_dict(include_sbom=True),
        },
        timeout=15,
    )
    if resp.status_code not in (200, 201):
        console.print(f"[bold red]Upload failed ({resp.status_code}):[/bold red] {resp.text}")
        sys.exit(1)
    data = resp.json()
    console.print(
        Panel.fit(
            f"[bold green]Release archived in 10-year CRA Vault[/bold green]\n"
            f"Release ID: {data.get('id')} | Version: {release_version}\n"
            f"Chain Hash (SHA-256): {data.get('chain_hash')}\n"
            f"Retention Until: {data.get('retention_until')}",
            title="ShieldCRA Vault",
        )
    )


def _render_rich_report(report: object, sbom_out: str | None) -> None:
    data = report.to_dict(include_sbom=False)  # type: ignore[attr-defined]
    summary = data["summary"]
    color = "green" if report.cra_score >= 75 else ("yellow" if report.cra_score >= 50 else "red")  # type: ignore[attr-defined]

    console.print(
        Panel.fit(
            f"[bold]{report.project_name}[/bold] ({report.project_version})\n"  # type: ignore[attr-defined]
            f"CRA Readiness Score: [bold {color}]{report.cra_score}/100 (Grade {report.grade})[/bold {color}]\n"  # type: ignore[attr-defined]
            f"Components: {summary['total_components']} | Vulns: {summary['vulnerabilities_total']} "
            f"(Crit: {summary['vulnerabilities_critical']}, High: {summary['vulnerabilities_high']}) | "
            f"AI BOM: {summary['ai_components_total']}\n"
            f"BSI TR-03183-2: {'COMPLIANT' if summary['bsi_compliant'] else 'NEEDS ACTION'}"
            + (f"\nSBOM written to: {sbom_out}" if sbom_out else ""),
            title="ShieldCRA Compliance Report",
        )
    )

    if data["recommendations"]:
        t = Table(title="Prioritized Compliance Gaps")
        t.add_column("Severity", style="bold")
        t.add_column("Regulation", style="cyan")
        t.add_column("Gap & Action")
        for g in data["recommendations"]:
            t.add_row(g["severity"], g["regulation"], f"{g['title']} — {g['remediation']}")
        console.print(t)


if __name__ == "__main__":
    main()
