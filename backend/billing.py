"""Gestión de planes SaaS, límites de cuota e integración con Stripe Billing."""

from __future__ import annotations

from typing import Any

from backend.config import settings

# Definición comercial de planes en EUR (alineada con el blueprint de monetización)
PLANS: dict[str, dict[str, Any]] = {
    "free": {
        "id": "free",
        "name": "Community Free",
        "price_eur_monthly": 0,
        "price_eur_yearly": 0,
        "max_products": 1,
        "retention_years": 1,
        "enisa_war_room": False,
        "ai_act_module": False,
        "white_label_pdf": False,
        "badge": "CLI & Public Scanner",
        "features": [
            "Unlimited public CLI & GitHub Action scans",
            "CycloneDX 1.6 & BSI TR-03183-2 validation",
            "1 tracked product in ShieldCRA Vault",
            "Basic CRA Readiness Score & CVE alerts",
        ],
    },
    "starter": {
        "id": "starter",
        "name": "Starter EU",
        "price_eur_monthly": 79,
        "price_eur_yearly": 790,
        "max_products": 3,
        "retention_years": 10,
        "enisa_war_room": False,
        "ai_act_module": True,
        "white_label_pdf": False,
        "badge": "Startups & Small Teams",
        "features": [
            "Up to 3 digital products / repositories",
            "10-year immutable SHA-256 release vault (CRA Art. 13)",
            "Annex VII Technical File & Annex V DoC PDF generator",
            "Hosted Public CVD Portal (/security/org) + security.txt",
            "EU AI Act BOM inventory & Art. 50 checklist",
        ],
    },
    "growth": {
        "id": "growth",
        "name": "Growth SME",
        "price_eur_monthly": 199,
        "price_eur_yearly": 1990,
        "max_products": 15,
        "retention_years": 10,
        "enisa_war_room": True,
        "ai_act_module": True,
        "white_label_pdf": False,
        "badge": "Most Popular",
        "features": [
            "Up to 15 digital products / IoT firmware lines",
            "ENISA Art. 14 Incident War Room (24h / 72h / 14d SLA timers)",
            "Automated CI/CD release archival via GitHub Action",
            "Continuous OSV.dev & KEV vulnerability monitoring",
            "Priority EU compliance updates through Dec 2027+",
        ],
    },
    "agency": {
        "id": "agency",
        "name": "Agency & Multi-Client",
        "price_eur_monthly": 499,
        "price_eur_yearly": 4990,
        "max_products": 100,
        "retention_years": 10,
        "enisa_war_room": True,
        "ai_act_module": True,
        "white_label_pdf": True,
        "badge": "Consultancies & Manufacturers",
        "features": [
            "Up to 100 client products across organizations",
            "White-label Annex VII & Annex V CE documentation PDFs",
            "Commercial AGPL-free license included",
            "Dedicated onboarding & custom ERP/CI integrations",
        ],
    },
}


def get_plan(plan_id: str) -> dict[str, Any]:
    return PLANS.get(plan_id, PLANS["free"])


def create_checkout_session(org: dict[str, Any], target_plan: str) -> dict[str, Any]:
    """Crea una sesión real de Stripe Checkout o un checkout simulado si no hay clave configurada."""
    if target_plan not in ("starter", "growth", "agency"):
        raise ValueError("Unsupported paid plan.")

    price_map = {
        "starter": settings.stripe_price_starter,
        "growth": settings.stripe_price_growth,
        "agency": settings.stripe_price_agency,
    }
    price_id = price_map.get(target_plan, "")

    if settings.stripe_secret_key and price_id:
        try:
            import stripe  # type: ignore[import-not-found]

            stripe.api_key = settings.stripe_secret_key
            session = stripe.checkout.Session.create(
                mode="subscription",
                line_items=[{"price": price_id, "quantity": 1}],
                customer_email=org.get("contact_email"),
                metadata={"org_id": str(org["id"]), "target_plan": target_plan},
                success_url=f"{settings.app_url}/?billing=success&plan={target_plan}#dashboard",
                cancel_url=f"{settings.app_url}/?billing=cancelled#pricing",
            )
            return {
                "mode": "stripe_live",
                "checkout_url": session.url,
                "session_id": session.id,
                "plan": target_plan,
            }
        except Exception as exc:
            raise RuntimeError(f"Stripe checkout error: {exc}") from exc

    # Modo simulación para entornos locales / demo antes de conectar la cuenta Stripe real
    return {
        "mode": "simulation",
        "checkout_url": None,
        "plan": target_plan,
        "message": "Stripe keys not configured — instant demo upgrade applied.",
    }
