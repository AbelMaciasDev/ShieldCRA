"""Capa de persistencia compatible con SQLite (local) y PostgreSQL (producción UE)."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generator

from backend.config import settings

# Esquema relacional compatible con SQLite y PostgreSQL (ajustando autoincremento)
SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    country TEXT NOT NULL DEFAULT 'DE',
    address TEXT NOT NULL DEFAULT 'European Union',
    contact_email TEXT NOT NULL,
    security_email TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    stripe_customer_id TEXT DEFAULT '',
    stripe_subscription_id TEXT DEFAULT '',
    api_key_hash TEXT DEFAULT '',
    api_key_prefix TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'owner',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    repo_url TEXT DEFAULT '',
    cra_class TEXT NOT NULL DEFAULT 'default',
    support_period_years INTEGER NOT NULL DEFAULT 5,
    ai_system_flag INTEGER NOT NULL DEFAULT 0,
    description TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    org_id INTEGER NOT NULL,
    version TEXT NOT NULL,
    cra_score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    components_count INTEGER NOT NULL DEFAULT 0,
    vuln_critical INTEGER NOT NULL DEFAULT 0,
    vuln_high INTEGER NOT NULL DEFAULT 0,
    ai_components_count INTEGER NOT NULL DEFAULT 0,
    bsi_compliant INTEGER NOT NULL DEFAULT 0,
    sbom_json TEXT NOT NULL,
    report_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    retention_until TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS enisa_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    incident_type TEXT NOT NULL DEFAULT 'actively_exploited_vuln',
    cve_id TEXT DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'CRITICAL',
    status TEXT NOT NULL DEFAULT 'open',
    detected_at TEXT NOT NULL,
    deadline_24h TEXT NOT NULL,
    deadline_72h TEXT NOT NULL,
    deadline_final TEXT NOT NULL,
    early_warning_notes TEXT DEFAULT '',
    notification_notes TEXT DEFAULT '',
    final_report_notes TEXT DEFAULT '',
    affected_member_states TEXT DEFAULT 'DE, ES, FR',
    mitigation_summary TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cvd_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    reporter_name TEXT NOT NULL,
    reporter_email TEXT NOT NULL,
    affected_product TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'HIGH',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    tracking_code TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY (org_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    project_name TEXT NOT NULL,
    cra_score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    components_count INTEGER NOT NULL DEFAULT 0,
    vulns_count INTEGER NOT NULL DEFAULT 0,
    ai_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


class Database:
    """Gestor de conexiones y consultas con soporte transparente SQLite / PostgreSQL."""

    def __init__(self, database_url: str | None = None) -> None:
        self.database_url = database_url or settings.database_url
        self.is_postgres = self.database_url.startswith(("postgres://", "postgresql://"))

    def _sqlite_path(self) -> str:
        raw = self.database_url.replace("sqlite:///", "", 1)
        if raw != ":memory:":
            Path(raw).parent.mkdir(parents=True, exist_ok=True)
        return raw

    def _adapt_sql(self, sql: str) -> str:
        """Convierte marcadores `?` a `%s` cuando se ejecuta contra PostgreSQL."""
        return sql.replace("?", "%s") if self.is_postgres else sql

    @contextmanager
    def connect(self) -> Generator[Any, None, None]:
        if self.is_postgres:
            import psycopg2  # type: ignore[import-not-found]
            import psycopg2.extras  # type: ignore[import-not-found]

            conn = psycopg2.connect(self.database_url)
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(self._sqlite_path(), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        """Inicializa las tablas si todavía no existen."""
        with self.connect() as conn:
            if self.is_postgres:
                pg_schema = SCHEMA_SQLITE.replace(
                    "INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY"
                )
                cur = conn.cursor()
                for stmt in [s.strip() for s in pg_schema.split(";") if s.strip()]:
                    cur.execute(stmt)
                cur.close()
            else:
                conn.executescript(SCHEMA_SQLITE)

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if self.is_postgres:
                import psycopg2.extras  # type: ignore[import-not-found]

                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute(self._adapt_sql(sql), params)
                rows = [dict(r) for r in cur.fetchall()]
                cur.close()
                return rows
            cur = conn.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self.fetch_all(sql, params)
        return rows[0] if rows else None

    def execute_insert(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.connect() as conn:
            if self.is_postgres:
                cur = conn.cursor()
                cur.execute(self._adapt_sql(sql) + " RETURNING id", params)
                new_id = int(cur.fetchone()[0])
                cur.close()
                return new_id
            cur = conn.execute(sql, params)
            return int(cur.lastrowid)

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.connect() as conn:
            cur = conn.cursor()
            cur.execute(self._adapt_sql(sql), params)
            count = cur.rowcount
            cur.close()
            return int(count)


db = Database()
