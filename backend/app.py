"""Aplicación principal FastAPI de ShieldCRA (API REST + Portal CVD + Frontend SaaS)."""

from __future__ import annotations

import json
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.auth import (
    create_access_token,
    generate_api_key,
    get_current_user,
    get_org_from_api_key,
    hash_password,
    verify_password,
)
from backend.billing import PLANS, create_checkout_session, get_plan
from backend.config import settings
from backend.database import db
from backend.pdf_generator import (
    build_annex_v_doc_pdf,
    build_annex_vii_pdf,
    build_enisa_incident_pdf,
)
from backend.seed import DEMO_EMAIL, SAMPLE_REPOS, compute_chain_hash, seed_demo_data
from shieldcra import __version__
from shieldcra.scanner import scan_files, scan_github_repo

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Inicializa el esquema de base de datos y carga el inquilino demo al arrancar."""
    db.init_schema()
    seed_demo_data()
    yield


app = FastAPI(
    title="ShieldCRA API",
    version=__version__,
    description="EU Cyber Resilience Act (CRA) & EU AI Act compliance automation platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=500)

# Caché ligero en memoria con TTL (segundos) para acelerar escaneos repetidos de muestras y GitHub
_PUBLIC_SCAN_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CACHE_TTL_SECONDS = 300.0


class SecurityHeadersMiddleware:
    """Middleware ASGI puro de cero sobrecarga que inyecta cabeceras HTTP de seguridad."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                existing = {k.lower() for k, _ in headers}
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                ]
                for k, v in defaults:
                    if k not in existing:
                        headers.append((k, v))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


app.add_middleware(SecurityHeadersMiddleware)


# ---------------------------------------------------------------------------
# Esquemas Pydantic de entrada
# ---------------------------------------------------------------------------


class PublicGitHubScanRequest(BaseModel):
    repo_url: str = Field(..., min_length=3, max_length=300)
    online_vuln_lookup: bool = True


class PublicSampleScanRequest(BaseModel):
    sample_id: str


class PublicPasteScanRequest(BaseModel):
    filename: str = Field(default="requirements.txt", max_length=120)
    content: str = Field(..., min_length=1, max_length=1_500_000)
    project_name: str = Field(default="uploaded-project", max_length=120)
    project_version: str = Field(default="1.0.0", max_length=40)
    online_vuln_lookup: bool = True


class RegisterRequest(BaseModel):
    org_name: str = Field(..., min_length=2, max_length=120)
    country: str = Field(default="ES", min_length=2, max_length=4)
    address: str = Field(default="European Union", max_length=200)
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class ProductCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    repo_url: str = Field(default="", max_length=300)
    cra_class: str = Field(default="default")
    support_period_years: int = Field(default=5, ge=1, le=15)
    ai_system_flag: bool = False
    description: str = Field(default="", max_length=500)


class ProductScanRequest(BaseModel):
    version: str = Field(default="1.0.0", min_length=1, max_length=50)
    repo_url: str | None = None
    sample_id: str | None = None
    manifest_filename: str | None = None
    manifest_content: str | None = None
    online_vuln_lookup: bool = False


class CIReleaseUploadRequest(BaseModel):
    product_id: int
    version: str = Field(..., min_length=1, max_length=50)
    report: dict[str, Any]


class EnisaIncidentCreateRequest(BaseModel):
    product_id: int
    title: str = Field(..., min_length=4, max_length=240)
    incident_type: str = Field(default="actively_exploited_vuln")
    cve_id: str = Field(default="", max_length=60)
    severity: str = Field(default="CRITICAL")
    affected_member_states: str = Field(default="EU-wide", max_length=120)
    early_warning_notes: str = Field(default="", max_length=2000)


class EnisaIncidentUpdateRequest(BaseModel):
    status: str | None = None
    early_warning_notes: str | None = None
    notification_notes: str | None = None
    final_report_notes: str | None = None
    mitigation_summary: str | None = None


class PublicCVDReportRequest(BaseModel):
    reporter_name: str = Field(..., min_length=2, max_length=120)
    reporter_email: str = Field(..., min_length=5, max_length=160)
    affected_product: str = Field(..., min_length=2, max_length=160)
    severity: str = Field(default="HIGH")
    title: str = Field(..., min_length=4, max_length=200)
    description: str = Field(..., min_length=10, max_length=4000)


class CVDStatusUpdateRequest(BaseModel):
    status: str


class CheckoutRequest(BaseModel):
    plan: str


# ---------------------------------------------------------------------------
# Utilidades internas
# ---------------------------------------------------------------------------


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or f"org-{secrets.token_hex(3)}"


def _record_public_scan(rep_dict: dict[str, Any]) -> None:
    summary = rep_dict.get("summary", {})
    db.execute_insert(
        """
        INSERT INTO public_scans (
            source_type, source_ref, project_name, cra_score, grade,
            components_count, vulns_count, ai_count, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rep_dict.get("source_type", "upload"),
            rep_dict.get("source_ref", ""),
            rep_dict.get("project_name", "unknown"),
            int(rep_dict.get("cra_score", 0)),
            str(rep_dict.get("grade", "F")),
            int(summary.get("total_components", 0)),
            int(summary.get("vulnerabilities_total", 0)),
            int(summary.get("ai_components_total", 0)),
            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )


def _archive_release(
    org_id: int,
    product_id: int,
    version: str,
    report_dict: dict[str, Any],
) -> dict[str, Any]:
    """Archiva un release en la bóveda inmutable de 10 años encadenando SHA-256."""
    last = db.fetch_one(
        "SELECT chain_hash FROM releases WHERE org_id = ? ORDER BY id DESC LIMIT 1",
        (org_id,),
    )
    previous_hash = last["chain_hash"] if last else ("0" * 64)

    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    retention_until = (now + timedelta(days=3652)).strftime("%Y-%m-%d")

    sbom_obj = report_dict.get("sbom_cyclonedx") or {}
    report_without_sbom = {k: v for k, v in report_dict.items() if k != "sbom_cyclonedx"}
    payload_sha256 = str(report_dict.get("report_sha256") or "")
    if not payload_sha256:
        import hashlib

        payload_sha256 = hashlib.sha256(
            json.dumps(report_without_sbom, sort_keys=True).encode("utf-8")
        ).hexdigest()

    chain_hash = compute_chain_hash(previous_hash, payload_sha256, version, now_iso)
    summary = report_dict.get("summary") or {}
    bsi = report_dict.get("bsi_validation") or {}

    rel_id = db.execute_insert(
        """
        INSERT INTO releases (
            product_id, org_id, version, cra_score, grade, components_count,
            vuln_critical, vuln_high, ai_components_count, bsi_compliant,
            sbom_json, report_json, payload_sha256, previous_hash, chain_hash,
            retention_until, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            product_id,
            org_id,
            version,
            int(report_dict.get("cra_score", 0)),
            str(report_dict.get("grade", "F")),
            int(summary.get("total_components", 0)),
            int(summary.get("vulnerabilities_critical", 0)),
            int(summary.get("vulnerabilities_high", 0)),
            int(summary.get("ai_components_total", 0)),
            1 if bsi.get("compliant") else 0,
            json.dumps(sbom_obj),
            json.dumps(report_without_sbom),
            payload_sha256,
            previous_hash,
            chain_hash,
            retention_until,
            now_iso,
        ),
    )

    return {
        "id": rel_id,
        "product_id": product_id,
        "version": version,
        "cra_score": int(report_dict.get("cra_score", 0)),
        "grade": str(report_dict.get("grade", "F")),
        "payload_sha256": payload_sha256,
        "previous_hash": previous_hash,
        "chain_hash": chain_hash,
        "retention_until": retention_until,
        "created_at": now_iso,
    }


# ---------------------------------------------------------------------------
# Endpoints de salud y escáner público gratuito (Lead Magnet PLG)
# ---------------------------------------------------------------------------


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": __version__,
        "cra_full_deadline": "2027-12-11",
        "enisa_art14_active_since": "2026-09-11",
    }


@app.get("/api/v1/public/samples")
def list_public_samples() -> list[dict[str, str]]:
    return [
        {"id": key, "label": str(val["label"]), "project_name": str(val["project_name"])}
        for key, val in SAMPLE_REPOS.items()
    ]


@app.post("/api/v1/public/scan/sample")
def scan_public_sample(req: PublicSampleScanRequest) -> dict[str, Any]:
    sample = SAMPLE_REPOS.get(req.sample_id)
    if not sample:
        raise HTTPException(status_code=404, detail="Sample project not found.")
    cache_key = f"sample:{req.sample_id}"
    cached = _PUBLIC_SCAN_CACHE.get(cache_key)
    if cached and (time.monotonic() - cached[0]) < _CACHE_TTL_SECONDS:
        return cached[1]
    report = scan_files(
        files_map=sample["files"],  # type: ignore[arg-type]
        project_name=str(sample["project_name"]),
        project_version=str(sample["version"]),
        source_type="sample",
        source_ref=req.sample_id,
        online_vuln_lookup=False,
    )
    rep_dict = report.to_dict(include_sbom=True)
    _PUBLIC_SCAN_CACHE[cache_key] = (time.monotonic(), rep_dict)
    _record_public_scan(rep_dict)
    return rep_dict


@app.post("/api/v1/public/scan/github")
def scan_public_github(req: PublicGitHubScanRequest) -> dict[str, Any]:
    cache_key = f"github:{req.repo_url.strip().lower()}:{req.online_vuln_lookup}"
    cached = _PUBLIC_SCAN_CACHE.get(cache_key)
    if cached and (time.monotonic() - cached[0]) < _CACHE_TTL_SECONDS:
        return cached[1]
    try:
        report = scan_github_repo(
            req.repo_url,
            github_token=settings.github_token or None,
            online_vuln_lookup=req.online_vuln_lookup and settings.osv_online_lookup,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    rep_dict = report.to_dict(include_sbom=True)
    _PUBLIC_SCAN_CACHE[cache_key] = (time.monotonic(), rep_dict)
    _record_public_scan(rep_dict)
    return rep_dict


@app.post("/api/v1/public/scan/paste")
def scan_public_paste(req: PublicPasteScanRequest) -> dict[str, Any]:
    report = scan_files(
        files_map={req.filename: req.content},
        project_name=req.project_name,
        project_version=req.project_version,
        source_type="paste",
        source_ref=req.filename,
        online_vuln_lookup=req.online_vuln_lookup and settings.osv_online_lookup,
    )
    rep_dict = report.to_dict(include_sbom=True)
    _record_public_scan(rep_dict)
    return rep_dict


@app.post("/api/v1/public/scan/upload")
async def scan_public_upload(
    file: UploadFile = File(...),
    project_name: str = Form(default="uploaded-manifest"),
    project_version: str = Form(default="1.0.0"),
) -> dict[str, Any]:
    raw_bytes = await file.read()
    if len(raw_bytes) > 2_500_000:
        raise HTTPException(status_code=413, detail="Manifest file exceeds 2.5 MB limit.")
    content = raw_bytes.decode("utf-8", errors="ignore")
    filename = file.filename or "requirements.txt"
    report = scan_files(
        files_map={filename: content},
        project_name=project_name,
        project_version=project_version,
        source_type="upload",
        source_ref=filename,
        online_vuln_lookup=settings.osv_online_lookup,
    )
    rep_dict = report.to_dict(include_sbom=True)
    _record_public_scan(rep_dict)
    return rep_dict


# ---------------------------------------------------------------------------
# Autenticación y acceso Demo 1-clic
# ---------------------------------------------------------------------------


@app.post("/api/v1/auth/register", status_code=201)
def register(req: RegisterRequest) -> dict[str, Any]:
    email_clean = req.email.strip().lower()
    if db.fetch_one("SELECT id FROM users WHERE email = ?", (email_clean,)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    base_slug = _slugify(req.org_name)
    slug = base_slug
    if db.fetch_one("SELECT id FROM organizations WHERE slug = ?", (slug,)):
        slug = f"{base_slug}-{secrets.token_hex(2)}"

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_api_key, api_key_hash, api_key_prefix = generate_api_key()

    org_id = db.execute_insert(
        """
        INSERT INTO organizations (name, slug, country, address, contact_email, security_email, plan, api_key_hash, api_key_prefix, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            req.org_name.strip(),
            slug,
            req.country.upper(),
            req.address.strip(),
            email_clean,
            f"security@{slug}.eu",
            "free",
            api_key_hash,
            api_key_prefix,
            now_iso,
        ),
    )
    user_id = db.execute_insert(
        """
        INSERT INTO users (org_id, email, full_name, role, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (org_id, email_clean, req.full_name.strip(), "owner", hash_password(req.password), now_iso),
    )

    token = create_access_token(user_id, org_id, email_clean, "owner")
    return {
        "access_token": token,
        "token_type": "bearer",
        "initial_api_key": raw_api_key,
        "user": {
            "id": user_id,
            "org_id": org_id,
            "email": email_clean,
            "full_name": req.full_name.strip(),
            "org_name": req.org_name.strip(),
            "org_slug": slug,
            "org_plan": "free",
        },
    }


@app.post("/api/v1/auth/login")
def login(req: LoginRequest) -> dict[str, Any]:
    email_clean = req.email.strip().lower()
    user = db.fetch_one(
        """
        SELECT u.*, o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan
        FROM users u JOIN organizations o ON o.id = u.org_id
        WHERE u.email = ?
        """,
        (email_clean,),
    )
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = create_access_token(user["id"], user["org_id"], user["email"], user["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "org_id": user["org_id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "org_name": user["org_name"],
            "org_slug": user["org_slug"],
            "org_plan": user["org_plan"],
        },
    }


@app.post("/api/v1/auth/demo")
def login_demo() -> dict[str, Any]:
    """Permite entrar en 1 clic a la cuenta demo europea (NordicEdge IoT GmbH)."""
    user = db.fetch_one(
        """
        SELECT u.*, o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan
        FROM users u JOIN organizations o ON o.id = u.org_id
        WHERE u.email = ?
        """,
        (DEMO_EMAIL,),
    )
    if not user:
        seed_demo_data()
        user = db.fetch_one(
            """
            SELECT u.*, o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan
            FROM users u JOIN organizations o ON o.id = u.org_id
            WHERE u.email = ?
            """,
            (DEMO_EMAIL,),
        )
    assert user is not None
    token = create_access_token(user["id"], user["org_id"], user["email"], user["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "org_id": user["org_id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "org_name": user["org_name"],
            "org_slug": user["org_slug"],
            "org_plan": user["org_plan"],
        },
    }


# ---------------------------------------------------------------------------
# Dashboard, Productos, Bóveda 10 años y Descargas PDF/SBOM
# ---------------------------------------------------------------------------


@app.get("/api/v1/dashboard")
def get_dashboard(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    products = db.fetch_all(
        "SELECT * FROM products WHERE org_id = ? ORDER BY id DESC", (org_id,)
    )
    releases = db.fetch_all(
        """
        SELECT r.id, r.product_id, p.name AS product_name, p.slug AS product_slug, r.version, r.cra_score, r.grade,
               r.components_count, r.vuln_critical, r.vuln_high, r.ai_components_count,
               r.bsi_compliant, r.payload_sha256, r.previous_hash, r.chain_hash,
               r.retention_until, r.created_at
        FROM releases r
        JOIN products p ON p.id = r.product_id
        WHERE r.org_id = ?
        ORDER BY r.id DESC
        """,
        (org_id,),
    )
    incidents = db.fetch_all(
        """
        SELECT e.*, p.name AS product_name
        FROM enisa_incidents e
        JOIN products p ON p.id = e.product_id
        WHERE e.org_id = ?
        ORDER BY e.id DESC
        """,
        (org_id,),
    )
    cvd_reports = db.fetch_all(
        "SELECT * FROM cvd_reports WHERE org_id = ? ORDER BY id DESC", (org_id,)
    )

    avg_score = (
        round(sum(r["cra_score"] for r in releases) / len(releases)) if releases else 0
    )
    plan_info = get_plan(user["org_plan"])

    return {
        "organization": {
            "id": org_id,
            "name": user["org_name"],
            "slug": user["org_slug"],
            "country": user["org_country"],
            "address": user["org_address"],
            "contact_email": user["contact_email"],
            "security_email": user["security_email"],
            "plan": user["org_plan"],
            "plan_details": plan_info,
            "api_key_prefix": user["api_key_prefix"],
            "cvd_portal_url": f"/security/{user['org_slug']}",
            "security_txt_url": f"/api/v1/public/cvd/{user['org_slug']}/security.txt",
        },
        "kpis": {
            "average_cra_score": avg_score,
            "products_count": len(products),
            "products_limit": plan_info["max_products"],
            "releases_archived": len(releases),
            "open_enisa_incidents": sum(1 for i in incidents if i["status"] != "closed"),
            "open_cvd_reports": sum(1 for c in cvd_reports if c["status"] != "resolved"),
            "total_ai_components": sum(r["ai_components_count"] for r in releases[: len(products) or 1]),
        },
        "products": products,
        "releases": releases,
        "enisa_incidents": incidents,
        "cvd_reports": cvd_reports,
    }


@app.post("/api/v1/products", status_code=201)
def create_product(
    req: ProductCreateRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    plan = get_plan(user["org_plan"])
    existing = db.fetch_all("SELECT id FROM products WHERE org_id = ?", (user["org_id"],))
    if len(existing) >= int(plan["max_products"]):
        raise HTTPException(
            status_code=402,
            detail=f"Plan '{plan['name']}' allows up to {plan['max_products']} products. Upgrade in Billing to add more.",
        )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    slug = _slugify(req.name)
    pid = db.execute_insert(
        """
        INSERT INTO products (org_id, name, slug, repo_url, cra_class, support_period_years, ai_system_flag, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["org_id"],
            req.name.strip(),
            slug,
            req.repo_url.strip(),
            req.cra_class,
            req.support_period_years,
            1 if req.ai_system_flag else 0,
            req.description.strip(),
            now_iso,
        ),
    )
    return db.fetch_one("SELECT * FROM products WHERE id = ?", (pid,)) or {"id": pid}


@app.post("/api/v1/products/{product_id}/scan", status_code=201)
def scan_and_archive_product(
    product_id: int,
    req: ProductScanRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Escanea un producto (vía GitHub, muestra o manifiesto pegado) y lo archiva en la bóveda de 10 años."""
    product = db.fetch_one(
        "SELECT * FROM products WHERE id = ? AND org_id = ?", (product_id, user["org_id"])
    )
    if not product:
        raise HTTPException(status_code=404, detail="Product not found.")

    if req.sample_id and req.sample_id in SAMPLE_REPOS:
        sample = SAMPLE_REPOS[req.sample_id]
        report = scan_files(
            files_map=sample["files"],  # type: ignore[arg-type]
            project_name=product["name"],
            project_version=req.version,
            source_type="sample",
            source_ref=req.sample_id,
            creator_org=user["org_name"],
            creator_contact=user["security_email"],
            online_vuln_lookup=req.online_vuln_lookup,
        )
    elif req.manifest_content:
        report = scan_files(
            files_map={req.manifest_filename or "requirements.txt": req.manifest_content},
            project_name=product["name"],
            project_version=req.version,
            source_type="dashboard_upload",
            source_ref=req.manifest_filename or "manifest",
            creator_org=user["org_name"],
            creator_contact=user["security_email"],
            online_vuln_lookup=req.online_vuln_lookup,
        )
    elif req.repo_url or product.get("repo_url"):
        target_url = req.repo_url or product["repo_url"]
        try:
            report = scan_github_repo(
                target_url,
                github_token=settings.github_token or None,
                online_vuln_lookup=req.online_vuln_lookup and settings.osv_online_lookup,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide a repo_url, manifest_content, or sample_id to scan.",
        )

    rep_dict = report.to_dict(include_sbom=True)
    archived = _archive_release(user["org_id"], product_id, req.version, rep_dict)
    return {"release": archived, "report": rep_dict}


@app.post("/api/v1/ci/releases", status_code=201)
def ci_upload_release(
    req: CIReleaseUploadRequest,
    org: dict[str, Any] = Depends(get_org_from_api_key),
) -> dict[str, Any]:
    """Endpoint autenticado por X-API-Key para GitHub Actions / CLI (`shieldcra upload`)."""
    product = db.fetch_one(
        "SELECT * FROM products WHERE id = ? AND org_id = ?", (req.product_id, org["id"])
    )
    if not product:
        raise HTTPException(status_code=404, detail="Product not found for this organization.")
    return _archive_release(org["id"], req.product_id, req.version, req.report)


@app.get("/api/v1/vault/verify")
def verify_vault_chain(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Verifica criptográficamente que la cadena SHA-256 de la bóveda de 10 años no ha sido alterada."""
    releases = db.fetch_all(
        "SELECT id, version, payload_sha256, previous_hash, chain_hash, created_at FROM releases WHERE org_id = ? ORDER BY id ASC",
        (user["org_id"],),
    )
    expected_prev = "0" * 64
    broken_ids: list[int] = []
    for r in releases:
        recomputed = compute_chain_hash(
            expected_prev, r["payload_sha256"], r["version"], r["created_at"]
        )
        if r["previous_hash"] != expected_prev or r["chain_hash"] != recomputed:
            broken_ids.append(r["id"])
        expected_prev = r["chain_hash"]

    return {
        "valid": len(broken_ids) == 0,
        "checked_releases": len(releases),
        "broken_release_ids": broken_ids,
        "head_chain_hash": expected_prev if releases else None,
    }


@app.get("/api/v1/releases/{release_id}")
def get_release_detail(
    release_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> dict[str, Any]:
    """Devuelve el detalle completo de un release archivado para el Inspector de Bóveda."""
    rel = db.fetch_one(
        """
        SELECT r.*, p.name AS product_name, p.slug AS product_slug, p.cra_class
        FROM releases r
        JOIN products p ON p.id = r.product_id
        WHERE r.id = ? AND r.org_id = ?
        """,
        (release_id, user["org_id"]),
    )
    if not rel:
        raise HTTPException(status_code=404, detail="Release not found.")
    report_data = json.loads(rel["report_json"])
    return {
        "id": rel["id"],
        "product_name": rel["product_name"],
        "product_slug": rel["product_slug"],
        "cra_class": rel["cra_class"],
        "version": rel["version"],
        "cra_score": rel["cra_score"],
        "grade": rel["grade"],
        "bsi_compliant": bool(rel["bsi_compliant"]),
        "payload_sha256": rel["payload_sha256"],
        "previous_hash": rel["previous_hash"],
        "chain_hash": rel["chain_hash"],
        "retention_until": rel["retention_until"],
        "created_at": rel["created_at"],
        "report": report_data,
    }


@app.get("/api/v1/badge/{org_slug}/{product_slug}.svg")
def get_public_cra_badge(org_slug: str, product_slug: str) -> Response:
    """Genera un badge SVG dinámico estilo Shields.io con la última puntuación CRA del producto."""
    row = db.fetch_one(
        """
        SELECT r.cra_score, r.grade, r.version
        FROM releases r
        JOIN products p ON p.id = r.product_id
        JOIN organizations o ON o.id = r.org_id
        WHERE o.slug = ? AND p.slug = ?
        ORDER BY r.id DESC LIMIT 1
        """,
        (org_slug, product_slug),
    )
    if row:
        score = int(row["cra_score"])
        grade = str(row["grade"])
        right_text = f"{score}/100 ({grade})"
        color = "#10b981" if score >= 75 else ("#f59e0b" if score >= 50 else "#ef4444")
    else:
        right_text = "unscanned"
        color = "#64748b"

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="174" height="22" role="img" aria-label="ShieldCRA: {right_text}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".12"/><stop offset="1" stop-opacity=".12"/></linearGradient>
  <clipPath id="r"><rect width="174" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="78" height="22" fill="#0f172a"/>
    <rect x="78" width="96" height="22" fill="{color}"/>
    <rect width="174" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="600">
    <text x="39" y="15">ShieldCRA</text>
    <text x="126" y="15">{right_text}</text>
  </g>
</svg>"""
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=300"},
    )


@app.get("/.well-known/security.txt", response_class=PlainTextResponse)
def get_root_security_txt() -> str:
    """Expone el archivo RFC 9116 security.txt propio de la plataforma ShieldCRA."""
    sec_file = Path(__file__).resolve().parent.parent / ".well-known" / "security.txt"
    if sec_file.exists():
        return sec_file.read_text(encoding="utf-8")
    return "Contact: mailto:security@shieldcra.eu\nPreferred-Languages: en, es, de, fr, it, pt\n"


@app.get("/api/v1/releases/{release_id}/sbom")
def download_release_sbom(
    release_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> Response:
    rel = db.fetch_one(
        "SELECT version, sbom_json FROM releases WHERE id = ? AND org_id = ?",
        (release_id, user["org_id"]),
    )
    if not rel:
        raise HTTPException(status_code=404, detail="Release not found.")
    return Response(
        content=rel["sbom_json"],
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="sbom-{rel["version"]}.cdx.json"'
        },
    )


@app.get("/api/v1/releases/{release_id}/pdf/annex-vii")
def download_annex_vii(
    release_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> Response:
    rel = db.fetch_one(
        "SELECT * FROM releases WHERE id = ? AND org_id = ?", (release_id, user["org_id"])
    )
    if not rel:
        raise HTTPException(status_code=404, detail="Release not found.")
    prod = db.fetch_one("SELECT * FROM products WHERE id = ?", (rel["product_id"],))
    org = db.fetch_one("SELECT * FROM organizations WHERE id = ?", (user["org_id"],))
    assert prod and org
    pdf_bytes = build_annex_vii_pdf(org, prod, rel)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="CRA-Annex-VII-{prod["slug"]}-{rel["version"]}.pdf"'
        },
    )


@app.get("/api/v1/releases/{release_id}/pdf/annex-v")
def download_annex_v(
    release_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> Response:
    rel = db.fetch_one(
        "SELECT * FROM releases WHERE id = ? AND org_id = ?", (release_id, user["org_id"])
    )
    if not rel:
        raise HTTPException(status_code=404, detail="Release not found.")
    prod = db.fetch_one("SELECT * FROM products WHERE id = ?", (rel["product_id"],))
    org = db.fetch_one("SELECT * FROM organizations WHERE id = ?", (user["org_id"],))
    assert prod and org
    pdf_bytes = build_annex_v_doc_pdf(org, prod, rel)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="EU-Declaration-Conformity-{prod["slug"]}-{rel["version"]}.pdf"'
        },
    )


# ---------------------------------------------------------------------------
# Sala de Crisis ENISA Artículo 14 (24h / 72h / 14 días)
# ---------------------------------------------------------------------------


@app.post("/api/v1/enisa/incidents", status_code=201)
def create_enisa_incident(
    req: EnisaIncidentCreateRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    prod = db.fetch_one(
        "SELECT * FROM products WHERE id = ? AND org_id = ?", (req.product_id, user["org_id"])
    )
    if not prod:
        raise HTTPException(status_code=404, detail="Product not found.")

    now = datetime.now(timezone.utc)
    final_delta = timedelta(days=14) if req.incident_type == "actively_exploited_vuln" else timedelta(days=30)

    inc_id = db.execute_insert(
        """
        INSERT INTO enisa_incidents (
            org_id, product_id, title, incident_type, cve_id, severity, status,
            detected_at, deadline_24h, deadline_72h, deadline_final,
            early_warning_notes, affected_member_states, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["org_id"],
            req.product_id,
            req.title.strip(),
            req.incident_type,
            req.cve_id.strip(),
            req.severity.upper(),
            "open",
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (now + timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (now + final_delta).strftime("%Y-%m-%dT%H:%M:%SZ"),
            req.early_warning_notes.strip(),
            req.affected_member_states.strip(),
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )
    return db.fetch_one("SELECT * FROM enisa_incidents WHERE id = ?", (inc_id,)) or {"id": inc_id}


@app.patch("/api/v1/enisa/incidents/{incident_id}")
def update_enisa_incident(
    incident_id: int,
    req: EnisaIncidentUpdateRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    inc = db.fetch_one(
        "SELECT * FROM enisa_incidents WHERE id = ? AND org_id = ?",
        (incident_id, user["org_id"]),
    )
    if not inc:
        raise HTTPException(status_code=404, detail="ENISA incident not found.")

    db.execute(
        """
        UPDATE enisa_incidents
        SET status = ?, early_warning_notes = ?, notification_notes = ?,
            final_report_notes = ?, mitigation_summary = ?
        WHERE id = ?
        """,
        (
            req.status if req.status is not None else inc["status"],
            req.early_warning_notes if req.early_warning_notes is not None else inc["early_warning_notes"],
            req.notification_notes if req.notification_notes is not None else inc["notification_notes"],
            req.final_report_notes if req.final_report_notes is not None else inc["final_report_notes"],
            req.mitigation_summary if req.mitigation_summary is not None else inc["mitigation_summary"],
            incident_id,
        ),
    )
    return db.fetch_one("SELECT * FROM enisa_incidents WHERE id = ?", (incident_id,)) or inc


@app.get("/api/v1/enisa/incidents/{incident_id}/pdf")
def download_enisa_incident_pdf(
    incident_id: int, user: dict[str, Any] = Depends(get_current_user)
) -> Response:
    inc = db.fetch_one(
        "SELECT * FROM enisa_incidents WHERE id = ? AND org_id = ?",
        (incident_id, user["org_id"]),
    )
    if not inc:
        raise HTTPException(status_code=404, detail="ENISA incident not found.")
    prod = db.fetch_one("SELECT * FROM products WHERE id = ?", (inc["product_id"],))
    org = db.fetch_one("SELECT * FROM organizations WHERE id = ?", (user["org_id"],))
    assert prod and org
    pdf_bytes = build_enisa_incident_pdf(org, prod, inc)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="ENISA-Art14-Report-{incident_id}.pdf"'
        },
    )


# ---------------------------------------------------------------------------
# Portal Público CVD y security.txt (RFC 9116)
# ---------------------------------------------------------------------------


@app.get("/api/v1/public/cvd/{org_slug}")
def get_public_cvd_org(org_slug: str) -> dict[str, Any]:
    org = db.fetch_one(
        "SELECT id, name, slug, country, security_email FROM organizations WHERE slug = ?",
        (org_slug,),
    )
    if not org:
        raise HTTPException(status_code=404, detail="Organization CVD portal not found.")
    products = db.fetch_all("SELECT name FROM products WHERE org_id = ?", (org["id"],))
    return {
        "organization": org["name"],
        "slug": org["slug"],
        "country": org["country"],
        "security_email": org["security_email"],
        "products": [p["name"] for p in products],
        "cra_notice": "Coordinated Vulnerability Disclosure portal compliant with EU Cyber Resilience Act Annex I Part II (5).",
    }


@app.post("/api/v1/public/cvd/{org_slug}/report", status_code=201)
def submit_public_cvd_report(org_slug: str, req: PublicCVDReportRequest) -> dict[str, Any]:
    org = db.fetch_one("SELECT id, name FROM organizations WHERE slug = ?", (org_slug,))
    if not org:
        raise HTTPException(status_code=404, detail="Organization CVD portal not found.")

    tracking_code = f"CVD-{datetime.now(timezone.utc).year}-{secrets.randbelow(8999) + 1000}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute_insert(
        """
        INSERT INTO cvd_reports (
            org_id, reporter_name, reporter_email, affected_product,
            severity, title, description, status, tracking_code, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            org["id"],
            req.reporter_name.strip(),
            req.reporter_email.strip(),
            req.affected_product.strip(),
            req.severity.upper(),
            req.title.strip(),
            req.description.strip(),
            "new",
            tracking_code,
            now_iso,
        ),
    )
    return {
        "status": "received",
        "tracking_code": tracking_code,
        "organization": org["name"],
        "message": "Your vulnerability report has been logged for PSIRT triage under our EU CRA CVD policy.",
    }


@app.get("/api/v1/public/cvd/{org_slug}/security.txt", response_class=PlainTextResponse)
def get_security_txt(org_slug: str) -> str:
    org = db.fetch_one(
        "SELECT name, slug, security_email FROM organizations WHERE slug = ?", (org_slug,)
    )
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    expires = (datetime.now(timezone.utc) + timedelta(days=365)).strftime("%Y-%m-%dT00:00:00Z")
    return "\n".join(
        [
            f"# RFC 9116 security.txt — {org['name']} (Generated by ShieldCRA)",
            f"Contact: mailto:{org['security_email']}",
            f"Contact: {settings.app_url}/security/{org['slug']}",
            f"Expires: {expires}",
            "Preferred-Languages: en, es, de, fr, it, pt",
            f"Policy: {settings.app_url}/security/{org['slug']}",
            f"Canonical: {settings.app_url}/api/v1/public/cvd/{org['slug']}/security.txt",
        ]
    )


@app.patch("/api/v1/cvd/reports/{report_id}")
def update_cvd_status(
    report_id: int,
    req: CVDStatusUpdateRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    rep = db.fetch_one(
        "SELECT * FROM cvd_reports WHERE id = ? AND org_id = ?", (report_id, user["org_id"])
    )
    if not rep:
        raise HTTPException(status_code=404, detail="CVD report not found.")
    db.execute("UPDATE cvd_reports SET status = ? WHERE id = ?", (req.status, report_id))
    return db.fetch_one("SELECT * FROM cvd_reports WHERE id = ?", (report_id,)) or rep


# ---------------------------------------------------------------------------
# Facturación Stripe y rotación de API Key CI/CD
# ---------------------------------------------------------------------------


@app.get("/api/v1/billing/plans")
def list_billing_plans() -> list[dict[str, Any]]:
    return [PLANS["free"], PLANS["starter"], PLANS["growth"], PLANS["agency"]]


@app.post("/api/v1/billing/checkout")
def billing_checkout(
    req: CheckoutRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    org = db.fetch_one("SELECT * FROM organizations WHERE id = ?", (user["org_id"],))
    assert org is not None
    try:
        result = create_checkout_session(org, req.plan)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    if result["mode"] == "simulation":
        db.execute("UPDATE organizations SET plan = ? WHERE id = ?", (req.plan, org["id"]))
    return result


@app.post("/api/v1/billing/webhook")
async def stripe_webhook(request: Request) -> dict[str, str]:
    """Recibe eventos de Stripe Checkout para activar suscripciones automáticamente."""
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    event_data: dict[str, Any]

    if settings.stripe_secret_key and settings.stripe_webhook_secret:
        try:
            import stripe  # type: ignore[import-not-found]

            stripe.api_key = settings.stripe_secret_key
            event_data = stripe.Webhook.construct_event(
                payload, sig_header, settings.stripe_webhook_secret
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid Stripe webhook: {exc}") from exc
    else:
        event_data = json.loads(payload.decode("utf-8") or "{}")

    if event_data.get("type") == "checkout.session.completed":
        obj = (event_data.get("data") or {}).get("object") or {}
        meta = obj.get("metadata") or {}
        org_id = meta.get("org_id")
        target_plan = meta.get("target_plan")
        if org_id and target_plan in PLANS:
            db.execute(
                "UPDATE organizations SET plan = ?, stripe_customer_id = ?, stripe_subscription_id = ? WHERE id = ?",
                (
                    target_plan,
                    str(obj.get("customer") or ""),
                    str(obj.get("subscription") or ""),
                    int(org_id),
                ),
            )
    return {"received": "true"}


@app.post("/api/v1/org/api-key/rotate")
def rotate_api_key(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, str]:
    raw_key, key_hash, prefix = generate_api_key()
    db.execute(
        "UPDATE organizations SET api_key_hash = ?, api_key_prefix = ? WHERE id = ?",
        (key_hash, prefix, user["org_id"]),
    )
    return {"api_key": raw_key, "prefix": prefix}


# ---------------------------------------------------------------------------
# Frontend Web y Portal CVD Público
# ---------------------------------------------------------------------------


@app.get("/security/{org_slug}")
def serve_cvd_portal(org_slug: str) -> FileResponse:
    return FileResponse(WEB_DIR / "cvd.html")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")
