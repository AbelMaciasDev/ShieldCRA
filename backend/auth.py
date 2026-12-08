"""Autenticación segura (PBKDF2-SHA256, JWT HS256 y API Keys CI/CD)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from fastapi import Header, HTTPException, status

from backend.config import settings
from backend.database import db


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password(password: str) -> str:
    """Genera un hash PBKDF2-HMAC-SHA256 con sal aleatoria de 16 bytes."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256$120000${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifica una contraseña contra su hash almacenado en tiempo constante."""
    try:
        _, iter_str, salt, hex_digest = stored_hash.split("$", 3)
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iter_str)
        )
        return hmac.compare_digest(dk.hex(), hex_digest)
    except Exception:
        return False


def create_access_token(user_id: int, org_id: int, email: str, role: str) -> str:
    """Firma un token JWT HS256 usando únicamente la librería estándar."""
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "org_id": org_id,
        "email": email,
        "role": role,
        "iat": now,
        "exp": now + (settings.jwt_expire_hours * 3600),
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    """Valida firma y expiración de un token JWT HS256."""
    try:
        h_b64, p_b64, s_b64 = token.split(".", 2)
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected = hmac.new(
            settings.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        provided = _b64url_decode(s_b64)
        if not hmac.compare_digest(expected, provided):
            raise ValueError("Invalid token signature")
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired session token: {exc}",
        ) from exc


def generate_api_key() -> tuple[str, str, str]:
    """Genera una API key CI/CD (`scra_live_...`), su hash SHA-256 y su prefijo visible."""
    raw_key = f"scra_live_{secrets.token_urlsafe(24)}"
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    prefix = raw_key[:16] + "..."
    return raw_key, key_hash, prefix


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def get_current_user(
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Dependencia FastAPI que resuelve el usuario y su organización desde Bearer JWT."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authorization token.",
        )
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    user = db.fetch_one(
        """
        SELECT u.id, u.org_id, u.email, u.full_name, u.role,
               o.name AS org_name, o.slug AS org_slug, o.plan AS org_plan,
               o.country AS org_country, o.address AS org_address,
               o.contact_email, o.security_email, o.api_key_prefix
        FROM users u
        JOIN organizations o ON o.id = u.org_id
        WHERE u.id = ?
        """,
        (int(payload["sub"]),),
    )
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")
    return user


def get_org_from_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    """Dependencia FastAPI que autentica pipelines CI/CD mediante X-API-Key."""
    if not x_api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-API-Key header.")
    org = db.fetch_one(
        "SELECT * FROM organizations WHERE api_key_hash = ?",
        (hash_api_key(x_api_key.strip()),),
    )
    if not org:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid CI/CD API key.")
    return org
