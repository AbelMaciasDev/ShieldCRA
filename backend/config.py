"""Configuración centralizada de ShieldCRA mediante variables de entorno."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Parámetros de ejecución de la aplicación SaaS."""

    app_name: str = os.getenv("APP_NAME", "ShieldCRA")
    app_env: str = os.getenv("APP_ENV", "development")
    app_url: str = os.getenv("APP_URL", "http://localhost:8000")
    database_url: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(Path(__file__).resolve().parent.parent / 'shieldcra.db').as_posix()}",
    )
    jwt_secret: str = os.getenv(
        "JWT_SECRET", "shieldcra-dev-secret-change-in-production-eu-2026"
    )
    jwt_expire_hours: int = int(os.getenv("JWT_EXPIRE_HOURS", "72"))
    stripe_secret_key: str = os.getenv("STRIPE_SECRET_KEY", "")
    stripe_webhook_secret: str = os.getenv("STRIPE_WEBHOOK_SECRET", "")
    stripe_price_starter: str = os.getenv("STRIPE_PRICE_STARTER_MONTHLY", "")
    stripe_price_growth: str = os.getenv("STRIPE_PRICE_GROWTH_MONTHLY", "")
    stripe_price_agency: str = os.getenv("STRIPE_PRICE_AGENCY_MONTHLY", "")
    github_token: str = os.getenv("GITHUB_TOKEN", "")
    osv_online_lookup: bool = os.getenv("OSV_ONLINE_LOOKUP", "true").lower() in {
        "1",
        "true",
        "yes",
    }


settings = Settings()
