"""Pruebas de integración de la API SaaS FastAPI de ShieldCRA."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any


class _ASGIResponse:
    """Respuesta HTTP capturada directamente desde el protocolo ASGI de FastAPI."""

    def __init__(self, status_code: int, headers: dict[str, str], content: bytes) -> None:
        self.status_code = status_code
        self.headers = headers
        self.content = content

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


def _asgi_request(
    app: Any,
    method: str,
    path: str,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> _ASGIResponse:
    """Ejecuta una petición HTTP real contra la aplicación ASGI sin abrir sockets."""
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    req_headers: list[tuple[bytes, bytes]] = [(b"host", b"testserver")]
    if json_body is not None:
        req_headers.append((b"content-type", b"application/json"))
    for k, v in (headers or {}).items():
        req_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": req_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }

    sent = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    body_chunks: list[bytes] = []
    never_disconnect = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        # Mantiene la conexión abierta mientras FileResponse/StreamingResponse envía el cuerpo
        await never_disconnect.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            body_chunks.append(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    return _ASGIResponse(status_code, resp_headers, b"".join(body_chunks))


class TestShieldCRAAPI(unittest.TestCase):
    """Prueba de punta a punta la API FastAPI de ShieldCRA sobre SQLite temporal."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_dir = tempfile.TemporaryDirectory()
        db_file = Path(cls._tmp_dir.name) / "test_shieldcra.db"
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
        os.environ["OSV_ONLINE_LOOKUP"] = "false"

        from backend import app as app_module
        from backend import auth as auth_module
        from backend import seed as seed_module
        from backend.database import Database

        cls.test_db = Database(f"sqlite:///{db_file.as_posix()}")
        app_module.db = cls.test_db
        auth_module.db = cls.test_db
        seed_module.db = cls.test_db
        cls.test_db.init_schema()
        seed_module.seed_demo_data()
        cls.app = app_module.app

        # Usa TestClient oficial de FastAPI cuando httpx está disponible (ej. GitHub Actions CI)
        try:
            from fastapi.testclient import TestClient

            cls._client = TestClient(cls.app)
        except Exception:
            cls._client = None

    def _req(
        self,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        if self._client is not None:
            return self._client.request(method, path, json=json_body, headers=headers)
        return _asgi_request(self.app, method, path, json_body=json_body, headers=headers)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_dir.cleanup()

    def test_health_and_public_sample_scan(self) -> None:
        r = self._req("GET", "/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

        scan = self._req(
            "POST",
            "/api/v1/public/scan/sample",
            json_body={"sample_id": "iot-edge-gateway"},
        )
        self.assertEqual(scan.status_code, 200)
        data = scan.json()
        self.assertIn("cra_score", data)
        self.assertEqual(data["sbom_cyclonedx"]["specVersion"], "1.6")
        self.assertGreater(data["summary"]["ai_components_total"], 0)

    def test_demo_auth_vault_pdfs_enisa_cvd_and_billing(self) -> None:
        # 1. Login Demo 1-clic
        auth = self._req("POST", "/api/v1/auth/demo")
        self.assertEqual(auth.status_code, 200)
        token = auth.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 2. Dashboard cargado con datos europeos
        dash = self._req("GET", "/api/v1/dashboard", headers=headers)
        self.assertEqual(dash.status_code, 200)
        d = dash.json()
        self.assertEqual(d["organization"]["slug"], "nordicedge-iot")
        self.assertGreaterEqual(len(d["releases"]), 3)

        # 3. Verificación de integridad de cadena SHA-256 en la Bóveda de 10 años
        verify = self._req("GET", "/api/v1/vault/verify", headers=headers)
        self.assertEqual(verify.status_code, 200)
        self.assertTrue(verify.json()["valid"])

        # 4. Inspector de detalle de release, Badge SVG dinámico y descarga de PDFs Anexo VII / V
        first_rel_id = d["releases"][0]["id"]
        rel_detail = self._req("GET", f"/api/v1/releases/{first_rel_id}", headers=headers)
        self.assertEqual(rel_detail.status_code, 200)
        self.assertIn("report", rel_detail.json())
        self.assertIn("chain_hash", rel_detail.json())

        badge_svg = self._req("GET", "/api/v1/badge/nordicedge-iot/nordicedge-gateway.svg")
        self.assertEqual(badge_svg.status_code, 200)
        self.assertIn("<svg", badge_svg.text)
        self.assertIn("ShieldCRA", badge_svg.text)

        root_sec = self._req("GET", "/.well-known/security.txt")
        self.assertEqual(root_sec.status_code, 200)
        self.assertIn("Preferred-Languages: en, es, de, fr, it, pt", root_sec.text)

        pdf7 = self._req(
            "GET", f"/api/v1/releases/{first_rel_id}/pdf/annex-vii", headers=headers
        )
        self.assertEqual(pdf7.status_code, 200)
        self.assertTrue(pdf7.content.startswith(b"%PDF-"))

        pdf5 = self._req(
            "GET", f"/api/v1/releases/{first_rel_id}/pdf/annex-v", headers=headers
        )
        self.assertEqual(pdf5.status_code, 200)
        self.assertTrue(pdf5.content.startswith(b"%PDF-"))

        # 5. Descarga de borrador ENISA Art. 14 PDF
        inc_id = d["enisa_incidents"][0]["id"]
        enisa_pdf = self._req(
            "GET", f"/api/v1/enisa/incidents/{inc_id}/pdf", headers=headers
        )
        self.assertEqual(enisa_pdf.status_code, 200)
        self.assertTrue(enisa_pdf.content.startswith(b"%PDF-"))

        # 6. Portal público CVD + security.txt + envío de reporte anónimo
        sec_txt = self._req("GET", "/api/v1/public/cvd/nordicedge-iot/security.txt")
        self.assertEqual(sec_txt.status_code, 200)
        self.assertIn("Contact: mailto:", sec_txt.text)
        self.assertIn("Preferred-Languages: en, es, de, fr, it, pt", sec_txt.text)
        self.assertEqual(sec_txt.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(sec_txt.headers.get("x-frame-options"), "DENY")

        cvd_sub = self._req(
            "POST",
            "/api/v1/public/cvd/nordicedge-iot/report",
            json_body={
                "reporter_name": "Test Researcher",
                "reporter_email": "sec@research.eu",
                "affected_product": "NordicEdge Gateway v2.4.0",
                "severity": "HIGH",
                "title": "Test memory leak in MQTT parser",
                "description": "Sending malformed QoS packets causes unbounded buffer growth.",
            },
        )
        self.assertEqual(cvd_sub.status_code, 201)
        self.assertIn("CVD-", cvd_sub.json()["tracking_code"])

        # 7. Checkout de plan (modo simulación) + rotación de API Key CI/CD + ingesta CI
        chk = self._req(
            "POST",
            "/api/v1/billing/checkout",
            headers=headers,
            json_body={"plan": "agency"},
        )
        self.assertEqual(chk.status_code, 200)
        self.assertEqual(chk.json()["plan"], "agency")

        rot = self._req("POST", "/api/v1/org/api-key/rotate", headers=headers)
        self.assertEqual(rot.status_code, 200)
        api_key = rot.json()["api_key"]
        self.assertTrue(api_key.startswith("scra_live_"))

        # Verifica que la landing HTML sirve correctamente
        idx = self._req("GET", "/")
        self.assertEqual(idx.status_code, 200)
        self.assertIn("ShieldCRA", idx.text)


if __name__ == "__main__":
    unittest.main()
