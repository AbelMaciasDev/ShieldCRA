# ShieldCRA — EU Cyber Resilience Act (CRA) & EU AI Act Compliance Copilot

[![EU CRA](https://img.shields.io/badge/EU%20CRA-Regulation%202024%2F2847-2563eb)](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act)
[![BSI TR-03183-2](https://img.shields.io/badge/SBOM-CycloneDX%201.6%20%2F%20BSI%20TR--03183--2-10b981)](https://www.bsi.bund.de/)
[![EU AI Act](https://img.shields.io/badge/EU%20AI%20Act-Art.%2050%20AI%20BOM-a855f7)](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai)
[![Live Demo EU](https://img.shields.io/badge/Live%20Demo-Frankfurt%20EU-10b981)](https://shieldcra-eu.onrender.com)
[![License](https://img.shields.io/badge/License-Open--Core%20AGPL--3.0%20%7C%20Commercial-0ea5e9)](LICENSE)

> **Live EU Demo & Free CRA Readiness Scanner:** https://shieldcra-eu.onrender.com (Hosted in Frankfurt, EU — click **1-Click Demo** to explore the SaaS Vault, ENISA Art. 14 War Room, and Annex VII / Annex V CE PDFs, or visit `/security/nordicedge-iot` for the live CVD portal).

**ShieldCRA** is a developer-first **EU RegTech SaaS & Open-Core CLI/GitHub Action** that automates compliance for European software vendors, IoT manufacturers, and tech agencies facing the **EU Cyber Resilience Act (CRA)** and **EU AI Act**.

- **ENISA Article 14 (24h / 72h / 14d reporting):** Active since **September 11, 2026**.
- **Full CRA Compliance & CE Marking (SBOM, Annex VII, Annex V):** Mandatory **December 11, 2027**.
- **10-Year Mandatory Retention:** Every release is cryptographically hash-chained (`SHA-256`) and archived.

---

## Key Capabilities

| Capability | Description |
| :--- | :--- |
| **Multi-Ecosystem SBOM Engine** | Parses 9 ecosystems: Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`), Node (`package.json`, `package-lock.json`), Java (`pom.xml`), **Gradle/Kotlin (`build.gradle` / `.kts`)**, **PHP (`composer.json`)**, Go (`go.mod`), Rust (`Cargo.lock`), Flutter (`pubspec.yaml`/`pubspec.lock`), and `Dockerfile`. |
| **Interactive EU CRA Class Wizard** | 15-second interactive scope & class classifier (Default Module A vs. Important Class I/II vs. Critical Annex IV + EU AI Act Art. 50 check). |
| **Release Audit Inspector & Live SVG Badge** | Inspect sealed release BSI checks, vulnerabilities, and SHA-256 chain hashes in-app, plus embed live SVG readiness badges (`/api/v1/badge/{org}/{product}.svg`) in GitHub READMEs. |
| **CycloneDX 1.6 & BSI TR-03183-2** | Generates machine-readable CycloneDX 1.6 SBOMs with PURLs, creator metadata, timestamps, SHA-256 digests, and validates strict BSI TR-03183-2 compliance. |
| **OSV.dev & CISA KEV Intelligence** | Detects known vulnerabilities and flags actively exploited flaws (CISA KEV) that trigger mandatory **24-hour ENISA early warnings**. |
| **EU AI Act BOM (Comply Once)** | Automatically detects AI/LLM SDKs (`openai`, `anthropic`, `google-genai`, `langchain`, `torch`, `onnxruntime`, etc.) and maps Art. 50 transparency & Annex III review obligations. |
| **10-Year Immutable SHA-256 Vault** | Tamper-evident hash-chained release archive with one-click chain verification. |
| **Annex VII & Annex V (CE) PDFs** | One-click PDF export for Technical Documentation (Annex VII) and EU Declaration of Conformity (Annex V, Module A). |
| **ENISA Art. 14 Incident War Room** | Live statutory countdown timers (24h Early Warning, 72h Tech Notification, 14d/1m Final Report) + structured PDF drafts. |
| **Hosted CVD Portal & `security.txt`** | Public vulnerability disclosure page (`/security/<org-slug>`) + RFC 9116 `security.txt` generator. |
| **Stripe SaaS Billing Built-in** | Multi-tenant plans (`Free`, `Starter €79/mo`, `Growth €199/mo`, `Agency €499/mo`) with Stripe Checkout + Webhooks (and local demo simulation mode). |
| **6-Language European UI (i18n)** | Instant full-interface translation across **English, Spanish, German, French, Italian, and Portuguese** (`EN / ES / DE / FR / IT / PT`) covering Landing, Scanner, Dashboard, ENISA War Room, and CVD Portal. |

---

## Architecture

```mermaid
flowchart LR
    DEV["GitHub Action / CLI<br/>shieldcra scan &amp; upload"] --> ENG["ShieldCRA Core Engine<br/>7 Parsers + CycloneDX 1.6<br/>BSI TR-03183-2 + OSV.dev + AI BOM"]
    WEB["Landing Live Scanner<br/>(Public GitHub / Lockfile)"] --> API["FastAPI Multi-Tenant SaaS<br/>JWT + API Keys + Stripe Billing"]
    ENG --> API
    API --> VAULT["10-Year SHA-256 Vault<br/>PostgreSQL / SQLite"]
    API --> PDF["PDF Generator<br/>Annex VII + Annex V CE + ENISA Art. 14"]
    API --> CVD["Public CVD Portal<br/>/security/&lt;org&gt; + security.txt"]
```

---

## Quickstart (Local in 60 Seconds)

```bash
# 1. Install dependencies
pip install -r requirements.txt
pip install -e .

# 2. Run the SaaS platform + Free Public Scanner
uvicorn backend.app:app --reload --port 8000
```

Open `http://localhost:8000`:
- Test the **Free Instant CRA Scanner** without signing up.
- Click **1-Click Demo** (`demo@shieldcra.eu` / `ShieldCRA2026!`) to explore `NordicEdge IoT GmbH` with sealed releases, Annex VII/V PDF downloads, active ENISA Art. 14 countdowns, and a live public CVD portal at `http://localhost:8000/security/nordicedge-iot`.

### CLI Usage

```bash
# Scan current repository and generate a BSI TR-03183-2 CycloneDX 1.6 SBOM
shieldcra scan . --sbom-out sbom.cdx.json --fail-under 75

# Scan any public GitHub repository directly
shieldcra scan --github owner/repo --format markdown

# Validate an existing CycloneDX or SPDX SBOM against BSI TR-03183-2
shieldcra check-bsi sbom.cdx.json
```

### GitHub Actions Drop-in

```yaml
- uses: AbelMaciasDev/ShieldCRA/action@v1
  with:
    fail-under: "75"
    sbom-out: "sbom.cdx.json"
    api-key: ${{ secrets.SHIELDCRA_API_KEY }}
    product-id: "1"
```

---

## Deployment (EU Region — GDPR Ready)

- **Render (1-Click Frankfurt EU):** Connect this repository using the included `render.yaml`.
- **Docker Compose (VPS EU):**
  ```bash
  docker compose up -d --build
  ```

---

## License

Dual-licensed under **AGPL-3.0-or-later** (Community/Open-Source) and **ShieldCRA Commercial License** for managed EU SaaS, AGPL-free internal deployment, white-label CE PDFs, and enterprise SLA. See [LICENSE](LICENSE).
