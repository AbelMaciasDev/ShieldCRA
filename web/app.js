/* Lógica interactiva completa de ShieldCRA con internacionalización convergente en 6 idiomas UE */

(() => {
  const { getLang, setLang, t, applyDomTranslations } = window.ShieldI18n;

  const STATE = {
    token: localStorage.getItem("shieldcra_token") || "",
    lastScan: null,
    dashboard: null,
    plans: [],
    timerInterval: null,
    authMode: "login",
    vaultVerifiedCount: null,
  };

  // Claves de características traducidas por cada plan de precios
  const PLAN_FEATURE_KEYS = {
    free: ["plan_free_f1", "plan_free_f2", "plan_free_f3", "plan_free_f4"],
    starter: ["plan_starter_f1", "plan_starter_f2", "plan_starter_f3", "plan_starter_f4", "plan_starter_f5"],
    growth: ["plan_growth_f1", "plan_growth_f2", "plan_growth_f3", "plan_growth_f4", "plan_growth_f5"],
    agency: ["plan_agency_f1", "plan_agency_f2", "plan_agency_f3", "plan_agency_f4"],
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (STATE.token) headers["Authorization"] = `Bearer ${STATE.token}`;
    if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, { ...options, headers });
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const j = await resp.json();
        detail = j.detail || detail;
      } catch (_) {}
      throw new Error(detail);
    }
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) return resp.json();
    return resp.text();
  }

  // Descarga autenticada de archivos PDF y SBOM
  async function downloadProtected(url, filename) {
    try {
      const resp = await fetch(url, {
        headers: { Authorization: `Bearer ${STATE.token}` },
      });
      if (!resp.ok) throw new Error(`Download failed (${resp.status})`);
      const blob = await resp.blob();
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(objUrl);
      showToast(t("toast_downloaded", { file: filename }));
    } catch (err) {
      showToast(err.message);
    }
  }

  function updateHeroDeadline() {
    const target = new Date("2027-12-11T00:00:00Z").getTime();
    const days = Math.max(0, Math.ceil((target - Date.now()) / (1000 * 60 * 60 * 24)));
    const el = $("#cra-countdown-text");
    if (el) el.textContent = t("hero_deadline", { days });
  }

  // Re-traduce absolutamente toda la interfaz (estática y dinámica) sin recargar la página
  function applyAllTranslations() {
    document.title = t("page_title");
    applyDomTranslations(document);
    updateHeroDeadline();
    renderPricing("#pricing-grid");
    if (STATE.lastScan) renderScanReport(STATE.lastScan);
    if (STATE.dashboard) renderDashboardViews(STATE.dashboard);
    $("#auth-modal-title").textContent =
      STATE.authMode === "login" ? t("auth_signin_title") : t("auth_register_title");
  }

  // Renderizado visual del informe del escáner CRA
  function renderScanReport(report) {
    STATE.lastScan = report;
    const container = $("#scan-results");
    const s = report.summary;
    const score = report.cra_score;
    const strokeColor = score >= 75 ? "#10b981" : score >= 50 ? "#f59e0b" : "#ef4444";
    const radius = 64;
    const circ = 2 * Math.PI * radius;
    const offset = circ - (score / 100) * circ;

    const pillars = [
      { label: t("pillar_sbom"), val: report.pillar_scores.sbom_bsi, max: 25 },
      { label: t("pillar_vuln"), val: report.pillar_scores.vulnerabilities, max: 25 },
      { label: t("pillar_cvd"), val: report.pillar_scores.cvd_hygiene, max: 20 },
      { label: t("pillar_supply"), val: report.pillar_scores.supply_chain, max: 15 },
      { label: t("pillar_ai"), val: report.pillar_scores.ai_act_docs, max: 15 },
    ];

    const vulnHtml =
      report.vulnerabilities.length === 0
        ? `<div class="item-row"><span class="badge badge-pass">${escapeHtml(t("vuln_clean"))}</span> ${escapeHtml(t("vuln_none_desc"))}</div>`
        : report.vulnerabilities
            .map(
              (v) => `
          <div class="item-row">
            <div class="item-row-top">
              <strong class="mono">${escapeHtml(v.id)}</strong>
              <div>
                ${v.cisa_kev ? '<span class="badge badge-critical">ENISA 24H KEV</span> ' : ""}
                <span class="badge badge-${v.severity.toLowerCase()}">${escapeHtml(v.severity)} · ${v.cvss_score}</span>
              </div>
            </div>
            <div class="muted">${escapeHtml(v.package_name)}@${escapeHtml(v.package_version)} (${escapeHtml(v.ecosystem)}) ${
                v.fixed_version ? `→ ${escapeHtml(t("vuln_fix"))}: <code>${escapeHtml(v.fixed_version)}</code>` : ""
              }</div>
            <div style="margin-top:4px;">${escapeHtml(v.summary)}</div>
          </div>`
            )
            .join("");

    const aiHtml =
      report.ai_bom.length === 0
        ? `<div class="item-row muted">${escapeHtml(t("ai_none_desc"))}</div>`
        : report.ai_bom
            .map(
              (a) => `
          <div class="item-row">
            <div class="item-row-top">
              <strong class="mono">${escapeHtml(a.package_name)}@${escapeHtml(a.version)}</strong>
              <span class="badge badge-ai">${escapeHtml(a.category)}</span>
            </div>
            <div class="muted">${escapeHtml(a.provider)} · ${escapeHtml(a.ai_act_role)}</div>
            <div style="margin-top:4px; color:#d8b4fe;">${escapeHtml(a.risk_hint)}</div>
          </div>`
            )
            .join("");

    const gapsHtml = report.recommendations
      .map((g) => {
        const normId = String(g.id || "").replace(/-/g, "_");
        const titleKey = `gap_${normId}_t`;
        const remKey = `gap_${normId}_r`;
        const localTitle = t(titleKey) !== titleKey ? t(titleKey) : g.title;
        const localRem = t(remKey) !== remKey ? t(remKey) : g.remediation;
        return `
      <div class="item-row">
        <div class="item-row-top">
          <strong>${escapeHtml(localTitle)}</strong>
          <span class="badge badge-${g.severity.toLowerCase()}">${escapeHtml(g.severity)}</span>
        </div>
        <div class="mono" style="font-size:0.74rem; color:var(--accent-bright); margin-bottom:4px;">${escapeHtml(g.regulation)}</div>
        <div class="muted">${escapeHtml(localRem)}</div>
      </div>`;
      })
      .join("");

    container.innerHTML = `
      <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:18px;">
        <div>
          <h3 style="font-size:1.2rem;">${escapeHtml(report.project_name)} <span class="mono muted" style="font-size:0.86rem;">(${escapeHtml(report.project_version)})</span></h3>
          <div class="muted" style="font-size:0.82rem;">
            ${s.total_components} ${escapeHtml(t("res_components"))} · ${escapeHtml(t("res_ecosystems"))}: ${escapeHtml((s.ecosystems || []).join(", ") || t("res_none"))} · SHA-256: <code class="mono">${escapeHtml(report.report_sha256.slice(0, 14))}…</code>
          </div>
        </div>
        <div style="display:flex; gap:10px; flex-wrap:wrap;">
          <button class="btn btn-ghost btn-sm" id="btn-download-public-sbom">${escapeHtml(t("res_download_sbom"))}</button>
          <button class="btn btn-emerald btn-sm" id="btn-upgrade-from-scan">${escapeHtml(t("res_archive_cta"))}</button>
        </div>
      </div>

      <div class="score-layout">
        <div class="gauge-box">
          <svg class="gauge-svg" viewBox="0 0 160 160">
            <circle class="gauge-bg" cx="80" cy="80" r="${radius}"></circle>
            <circle class="gauge-fg" cx="80" cy="80" r="${radius}" stroke="${strokeColor}"
              stroke-dasharray="${circ}" stroke-dashoffset="${offset}"></circle>
            <text x="80" y="76" text-anchor="middle" fill="#f8fafc" font-size="34" font-weight="800">${score}</text>
            <text x="80" y="98" text-anchor="middle" fill="#94a3b8" font-size="13" font-weight="700">${escapeHtml(t("res_grade", { grade: report.grade }))}</text>
          </svg>
          <div style="margin-top:8px;">
            <span class="badge ${s.bsi_compliant ? "badge-pass" : "badge-high"}">
              ${escapeHtml(s.bsi_compliant ? t("res_bsi_pass", { score: report.bsi_validation.score }) : t("res_bsi_gaps", { score: report.bsi_validation.score }))}
            </span>
          </div>
        </div>

        <div class="pillar-grid">
          ${pillars
            .map(
              (p) => `
            <div class="pillar-card">
              <div class="pillar-head">
                <span>${escapeHtml(p.label)}</span>
                <strong class="mono">${p.val}/${p.max}</strong>
              </div>
              <div class="pillar-bar"><div class="pillar-fill" style="width:${Math.round((p.val / p.max) * 100)}%"></div></div>
            </div>`
            )
            .join("")}
        </div>
      </div>

      <div class="results-cols">
        <div class="sub-panel">
          <h4>${escapeHtml(t("panel_vulns"))} <span class="badge ${s.vulnerabilities_critical > 0 ? "badge-critical" : "badge-info"}">${s.vulnerabilities_total}</span></h4>
          <div class="item-list">${vulnHtml}</div>
        </div>
        <div class="sub-panel">
          <h4>${escapeHtml(t("panel_ai_bom"))} <span class="badge badge-ai">${s.ai_components_total}</span></h4>
          <div class="item-list">${aiHtml}</div>
        </div>
        <div class="sub-panel">
          <h4>${escapeHtml(t("panel_gaps"))} <span class="badge badge-medium">${report.recommendations.length}</span></h4>
          <div class="item-list">${gapsHtml}</div>
        </div>
      </div>
    `;

    container.classList.remove("hidden");

    $("#btn-download-public-sbom").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(report.sbom_cyclonedx, null, 2)], {
        type: "application/vnd.cyclonedx+json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${report.project_name.replace(/[^a-z0-9_-]/gi, "_")}.cdx.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(t("toast_sbom_dl"));
    });

    $("#btn-upgrade-from-scan").addEventListener("click", () => {
      if (STATE.token) {
        openDashboard();
      } else {
        loginDemo();
      }
    });
  }

  async function runPublicScan(fn) {
    $("#scan-loading").classList.remove("hidden");
    $("#scan-results").classList.add("hidden");
    try {
      const report = await fn();
      renderScanReport(report);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    } finally {
      $("#scan-loading").classList.add("hidden");
    }
  }

  // Renderizado de precios 100% traducido (landing y pestaña Billing del dashboard)
  function renderPricing(targetId, currentPlan = "") {
    const grid = $(targetId);
    if (!grid || !STATE.plans.length) return;
    grid.innerHTML = STATE.plans
      .map((p) => {
        const isFeatured = p.id === "growth";
        const isCurrent = currentPlan && currentPlan === p.id;
        const planName = t(`plan_${p.id}_name`);
        const planBadge = t(`plan_${p.id}_badge`);
        const featKeys = PLAN_FEATURE_KEYS[p.id] || [];
        const features = featKeys.length ? featKeys.map((k) => t(k)) : p.features;

        return `
          <div class="price-card ${isFeatured ? "featured" : ""}">
            <div>
              <span class="badge ${isFeatured ? "badge-info" : "badge-low"}">${escapeHtml(planBadge)}</span>
              <h3 style="margin-top:12px; font-size:1.2rem;">${escapeHtml(planName)}</h3>
              <div class="price-amount">€${p.price_eur_monthly}<span>${escapeHtml(t("per_month"))}</span></div>
              <div class="muted" style="font-size:0.8rem;">${
                p.price_eur_yearly > 0
                  ? escapeHtml(t("yearly_note", { price: p.price_eur_yearly }))
                  : escapeHtml(t("free_forever"))
              }</div>
              <ul class="feature-list">
                ${features.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}
              </ul>
            </div>
            <button class="btn ${isFeatured ? "btn-primary" : "btn-ghost"}" style="width:100%;"
              data-choose-plan="${p.id}" ${isCurrent ? "disabled" : ""}>
              ${
                isCurrent
                  ? escapeHtml(t("btn_current_plan"))
                  : p.id === "free"
                  ? escapeHtml(t("btn_start_free"))
                  : escapeHtml(t("btn_upgrade_to", { name: planName }))
              }
            </button>
          </div>`;
      })
      .join("");

    grid.querySelectorAll("[data-choose-plan]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const plan = btn.getAttribute("data-choose-plan");
        if (!STATE.token) {
          openAuthModal("register");
          return;
        }
        if (plan === "free") {
          openDashboard();
          return;
        }
        try {
          const res = await apiFetch("/api/v1/billing/checkout", {
            method: "POST",
            body: JSON.stringify({ plan }),
          });
          if (res.checkout_url) {
            window.location.href = res.checkout_url;
          } else {
            showToast(t("toast_upgraded", { plan: t(`plan_${plan}_name`) }));
            await loadDashboard();
          }
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  }

  function updateNavSessionUI() {
    const loggedIn = Boolean(STATE.token);
    $("#btn-nav-auth").classList.toggle("hidden", loggedIn);
    $("#btn-nav-demo").classList.toggle("hidden", loggedIn);
    $("#btn-nav-dashboard").classList.toggle("hidden", !loggedIn);
    $("#btn-nav-logout").classList.toggle("hidden", !loggedIn);
  }

  function showLanding() {
    $("#landing-view").classList.remove("hidden");
    $("#dashboard-view").classList.add("hidden");
    clearInterval(STATE.timerInterval);
  }

  async function openDashboard() {
    $("#landing-view").classList.add("hidden");
    $("#dashboard-view").classList.remove("hidden");
    await loadDashboard();
  }

  function formatRemaining(isoString) {
    const diffMs = new Date(isoString).getTime() - Date.now();
    if (diffMs <= 0) return t("enisa_overdue");
    const totalSec = Math.floor(diffMs / 1000);
    const days = Math.floor(totalSec / 86400);
    const hrs = Math.floor((totalSec % 86400) / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    return days > 0 ? `${days}d ${hrs}h ${mins}m` : `${hrs}h ${mins}m ${secs}s`;
  }

  // Pinta todas las vistas dinámicas del Dashboard en el idioma activo
  function renderDashboardViews(data) {
    const org = data.organization;
    const k = data.kpis;

    $("#dash-org-name").textContent = org.name;
    $("#dash-plan-badge").textContent = t(`plan_${org.plan}_name`);
    $("#dash-org-meta").textContent = `${org.address} (${org.country}) · PSIRT: ${org.security_email}`;
    $("#link-open-cvd").href = org.cvd_portal_url;
    $("#cicd-key-prefix").textContent = org.api_key_prefix || "—";

    const chainBadge = $("#vault-chain-status");
    if (STATE.vaultVerifiedCount !== null) {
      chainBadge.className = "badge badge-pass";
      chainBadge.textContent = t("vault_verified", { count: STATE.vaultVerifiedCount });
    } else {
      chainBadge.className = "badge badge-pass";
      chainBadge.textContent = t("vault_ready");
    }

    $("#dash-kpis").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t("kpi_avg_score"))}</div>
        <div class="kpi-value" style="color:${k.average_cra_score >= 75 ? "var(--emerald)" : "var(--amber)"}">${k.average_cra_score}/100</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t("kpi_products"))}</div>
        <div class="kpi-value">${k.products_count} <span class="muted" style="font-size:1rem;">/ ${k.products_limit}</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t("kpi_releases"))}</div>
        <div class="kpi-value">${k.releases_archived}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">${escapeHtml(t("kpi_enisa_cvd"))}</div>
        <div class="kpi-value" style="color:${k.open_enisa_incidents > 0 ? "var(--red)" : "var(--emerald)"}">${k.open_enisa_incidents} / ${k.open_cvd_reports}</div>
      </div>
    `;

    const prodOptions = data.products
      .map((p) => `<option value="${p.id}">${escapeHtml(p.name)} (${escapeHtml(p.cra_class)})</option>`)
      .join("");
    $("#select-release-product").innerHTML = prodOptions;
    $("#select-incident-product").innerHTML = prodOptions;

    $("#tbody-releases").innerHTML =
      data.releases.length === 0
        ? `<tr><td colspan="7" class="muted">${escapeHtml(t("vault_empty"))}</td></tr>`
        : data.releases
            .map(
              (r) => `
          <tr>
            <td><strong>${escapeHtml(r.product_name)}</strong><br><span class="mono muted">${escapeHtml(r.version)}</span></td>
            <td><span class="badge ${r.cra_score >= 75 ? "badge-pass" : r.cra_score >= 50 ? "badge-medium" : "badge-critical"}">${r.cra_score}/100 (${r.grade})</span></td>
            <td class="mono">${r.components_count} deps · <span style="color:#fca5a5;">${r.vuln_critical}C</span> / <span style="color:#fdba74;">${r.vuln_high}H</span></td>
            <td><span class="badge badge-ai">${r.ai_components_count} AI</span></td>
            <td class="mono">${escapeHtml(r.retention_until)}</td>
            <td class="mono muted" title="${escapeHtml(r.chain_hash)}">${escapeHtml(r.chain_hash.slice(0, 12))}…</td>
            <td>
              <div style="display:flex; gap:6px; flex-wrap:nowrap;">
                <button class="btn btn-ghost btn-sm" style="white-space:nowrap;" data-dl-sbom="${r.id}" data-ver="${escapeHtml(r.version)}">${escapeHtml(t("btn_sbom"))}</button>
                <button class="btn btn-primary btn-sm" style="white-space:nowrap;" data-dl-annex7="${r.id}" data-ver="${escapeHtml(r.version)}">${escapeHtml(t("btn_annex7"))}</button>
                <button class="btn btn-emerald btn-sm" style="white-space:nowrap;" data-dl-annex5="${r.id}" data-ver="${escapeHtml(r.version)}">${escapeHtml(t("btn_annex5"))}</button>
              </div>
            </td>
          </tr>`
            )
            .join("");

    $$("[data-dl-sbom]").forEach((b) =>
      b.addEventListener("click", () =>
        downloadProtected(`/api/v1/releases/${b.dataset.dlSbom}/sbom`, `sbom-${b.dataset.ver}.cdx.json`)
      )
    );
    $$("[data-dl-annex7]").forEach((b) =>
      b.addEventListener("click", () =>
        downloadProtected(`/api/v1/releases/${b.dataset.dlAnnex7}/pdf/annex-vii`, `CRA-Annex-VII-${b.dataset.ver}.pdf`)
      )
    );
    $$("[data-dl-annex5]").forEach((b) =>
      b.addEventListener("click", () =>
        downloadProtected(`/api/v1/releases/${b.dataset.dlAnnex5}/pdf/annex-v`, `EU-Declaration-Conformity-${b.dataset.ver}.pdf`)
      )
    );

    renderEnisaIncidents(data.enisa_incidents);

    $("#cvd-reports-list").innerHTML =
      data.cvd_reports.length === 0
        ? `<div class="item-row muted">${escapeHtml(t("cvd_empty"))}</div>`
        : data.cvd_reports
            .map(
              (c) => `
          <div class="item-row">
            <div class="item-row-top">
              <strong class="mono">${escapeHtml(c.tracking_code)} — ${escapeHtml(c.title)}</strong>
              <span class="badge badge-${c.severity.toLowerCase()}">${escapeHtml(c.severity)}</span>
            </div>
            <div class="muted">${escapeHtml(c.affected_product)} · ${escapeHtml(t("cvd_reported_by"))} ${escapeHtml(c.reporter_name)}</div>
            <p style="margin:6px 0;">${escapeHtml(c.description)}</p>
            <div style="display:flex; gap:8px; align-items:center;">
              <span class="badge badge-info">${escapeHtml(c.status)}</span>
              ${
                c.status !== "resolved"
                  ? `<button class="btn btn-ghost btn-sm" data-resolve-cvd="${c.id}">${escapeHtml(t("btn_mark_resolved"))}</button>`
                  : ""
              }
            </div>
          </div>`
            )
            .join("");

    $$("[data-resolve-cvd]").forEach((b) =>
      b.addEventListener("click", async () => {
        await apiFetch(`/api/v1/cvd/reports/${b.dataset.resolveCvd}`, {
          method: "PATCH",
          body: JSON.stringify({ status: "resolved" }),
        });
        showToast(t("toast_cvd_resolved"));
        loadDashboard();
      })
    );

    renderPricing("#dash-pricing-grid", org.plan);
  }

  async function loadDashboard() {
    try {
      const data = await apiFetch("/api/v1/dashboard");
      STATE.dashboard = data;
      renderDashboardViews(data);
      const secTxt = await apiFetch(data.organization.security_txt_url);
      $("#preview-security-txt").textContent = secTxt;
    } catch (err) {
      showToast(err.message);
      logout();
    }
  }

  function renderEnisaIncidents(incidents) {
    const list = $("#enisa-incidents-list");
    clearInterval(STATE.timerInterval);

    if (!incidents.length) {
      list.innerHTML = `<div class="card muted" style="padding:22px;">${escapeHtml(t("enisa_empty"))}</div>`;
      return;
    }

    list.innerHTML = incidents
      .map(
        (inc) => `
      <div class="card" style="padding:22px; border-color:${inc.status === "closed" ? "var(--border)" : "rgba(239,68,68,0.4)"};">
        <div style="display:flex; flex-wrap:wrap; justify-content:space-between; gap:10px; align-items:center;">
          <div>
            <span class="badge badge-critical">${escapeHtml(inc.severity)}</span>
            <span class="badge badge-info">${escapeHtml(inc.status)}</span>
            <strong style="margin-left:8px; font-size:1.02rem;">${escapeHtml(inc.title)}</strong>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button class="btn btn-ghost btn-sm" data-enisa-pdf="${inc.id}">${escapeHtml(t("btn_enisa_pdf"))}</button>
            ${
              inc.status === "open"
                ? `<button class="btn btn-primary btn-sm" data-enisa-next="${inc.id}" data-status="early_warning_sent">${escapeHtml(t("btn_enisa_24h"))}</button>`
                : inc.status === "early_warning_sent"
                ? `<button class="btn btn-primary btn-sm" data-enisa-next="${inc.id}" data-status="notification_sent">${escapeHtml(t("btn_enisa_72h"))}</button>`
                : inc.status !== "closed"
                ? `<button class="btn btn-emerald btn-sm" data-enisa-next="${inc.id}" data-status="closed">${escapeHtml(t("btn_enisa_close"))}</button>`
                : ""
            }
          </div>
        </div>
        <div class="muted" style="font-size:0.84rem; margin-top:6px;">
          ${escapeHtml(t("lbl_product"))}: <strong>${escapeHtml(inc.product_name)}</strong> · CVE: <code class="mono">${escapeHtml(inc.cve_id || "N/A")}</code> · ${escapeHtml(t("enisa_states"))}: ${escapeHtml(inc.affected_member_states)}
        </div>
        <div class="countdown-box">
          <div class="countdown-pill">
            <div class="label">${escapeHtml(t("enisa_24h"))}</div>
            <div class="timer" data-deadline="${inc.deadline_24h}" style="color:#fca5a5;">--</div>
          </div>
          <div class="countdown-pill">
            <div class="label">${escapeHtml(t("enisa_72h"))}</div>
            <div class="timer" data-deadline="${inc.deadline_72h}" style="color:#fcd34d;">--</div>
          </div>
          <div class="countdown-pill">
            <div class="label">${escapeHtml(t("enisa_final"))}</div>
            <div class="timer" data-deadline="${inc.deadline_final}" style="color:#7dd3fc;">--</div>
          </div>
        </div>
        <div class="muted" style="font-size:0.85rem;">${escapeHtml(inc.early_warning_notes || inc.mitigation_summary || "")}</div>
      </div>`
      )
      .join("");

    const tick = () => {
      $$("[data-deadline]").forEach((el) => {
        el.textContent = formatRemaining(el.getAttribute("data-deadline"));
      });
    };
    tick();
    STATE.timerInterval = setInterval(tick, 1000);

    $$("[data-enisa-pdf]").forEach((b) =>
      b.addEventListener("click", () =>
        downloadProtected(`/api/v1/enisa/incidents/${b.dataset.enisaPdf}/pdf`, `ENISA-Art14-Incident-${b.dataset.enisaPdf}.pdf`)
      )
    );
    $$("[data-enisa-next]").forEach((b) =>
      b.addEventListener("click", async () => {
        await apiFetch(`/api/v1/enisa/incidents/${b.dataset.enisaNext}`, {
          method: "PATCH",
          body: JSON.stringify({ status: b.dataset.status }),
        });
        showToast(t("toast_enisa_updated", { status: b.dataset.status }));
        loadDashboard();
      })
    );
  }

  function openAuthModal(mode = "login") {
    $("#auth-modal").classList.remove("hidden");
    switchAuthMode(mode);
  }

  function closeAuthModal() {
    $("#auth-modal").classList.add("hidden");
  }

  function switchAuthMode(mode) {
    STATE.authMode = mode;
    $$("[data-auth-mode]").forEach((b) => b.classList.toggle("active", b.dataset.authMode === mode));
    $("#form-login").classList.toggle("hidden", mode !== "login");
    $("#form-register").classList.toggle("hidden", mode !== "register");
    $("#auth-modal-title").textContent =
      mode === "login" ? t("auth_signin_title") : t("auth_register_title");
  }

  async function loginDemo() {
    try {
      const res = await apiFetch("/api/v1/auth/demo", { method: "POST" });
      STATE.token = res.access_token;
      localStorage.setItem("shieldcra_token", STATE.token);
      updateNavSessionUI();
      showToast(t("toast_demo_in", { org: res.user.org_name }));
      await openDashboard();
    } catch (err) {
      showToast(err.message);
    }
  }

  function logout() {
    STATE.token = "";
    STATE.dashboard = null;
    STATE.vaultVerifiedCount = null;
    localStorage.removeItem("shieldcra_token");
    updateNavSessionUI();
    showLanding();
  }

  async function init() {
    // Sincroniza selector de los 6 idiomas europeos con el idioma guardado o del navegador
    const langSel = $("#lang-select");
    langSel.value = getLang();
    langSel.addEventListener("change", () => {
      setLang(langSel.value);
      applyAllTranslations();
    });

    updateNavSessionUI();
    applyAllTranslations();

    try {
      STATE.plans = await apiFetch("/api/v1/billing/plans");
      renderPricing("#pricing-grid");
    } catch (_) {}

    // Pestañas del escáner público
    $$("[data-scan-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.scanTab;
        $$("[data-scan-tab]").forEach((b) => b.classList.toggle("active", b === btn));
        ["samples", "github", "paste"].forEach((tab) =>
          $(`#scan-tab-${tab}`).classList.toggle("hidden", tab !== target)
        );
      });
    });

    $$("[data-sample-id]").forEach((card) => {
      card.addEventListener("click", () => {
        runPublicScan(() =>
          apiFetch("/api/v1/public/scan/sample", {
            method: "POST",
            body: JSON.stringify({ sample_id: card.dataset.sampleId }),
          })
        );
      });
    });

    $("#btn-scan-github").addEventListener("click", () => {
      const repo_url = $("#input-github-url").value.trim();
      if (!repo_url) return showToast(t("toast_enter_repo"));
      runPublicScan(() =>
        apiFetch("/api/v1/public/scan/github", {
          method: "POST",
          body: JSON.stringify({ repo_url }),
        })
      );
    });

    $("#input-upload-file").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      $("#textarea-manifest").value = await file.text();
      const opt = Array.from($("#select-manifest-name").options).find(
        (o) => o.value.toLowerCase() === file.name.toLowerCase()
      );
      if (opt) $("#select-manifest-name").value = opt.value;
      showToast(t("toast_loaded_file", { file: file.name }));
    });

    $("#btn-scan-paste").addEventListener("click", () => {
      const content = $("#textarea-manifest").value.trim();
      if (!content) return showToast(t("toast_paste_first"));
      runPublicScan(() =>
        apiFetch("/api/v1/public/scan/paste", {
          method: "POST",
          body: JSON.stringify({
            filename: $("#select-manifest-name").value,
            project_name: $("#input-paste-project").value.trim() || "my-eu-product",
            content,
          }),
        })
      );
    });

    $("#btn-copy-yaml").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("#snippet-gh-action").textContent);
      showToast(t("toast_yaml_copied"));
    });

    // Botones de navegación, modal accesible (Escape y clic fuera) y demo
    $("#btn-nav-demo").addEventListener("click", loginDemo);
    $("#btn-hero-demo").addEventListener("click", loginDemo);
    $("#btn-nav-auth").addEventListener("click", () => openAuthModal("login"));
    $("#btn-close-modal").addEventListener("click", closeAuthModal);
    $("#auth-modal").addEventListener("click", (e) => {
      if (e.target === $("#auth-modal")) closeAuthModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("#auth-modal").classList.contains("hidden")) closeAuthModal();
    });
    $("#btn-nav-dashboard").addEventListener("click", openDashboard);
    $("#btn-nav-logout").addEventListener("click", logout);
    $("#btn-back-landing").addEventListener("click", showLanding);
    $("#brand-home").addEventListener("click", (e) => {
      e.preventDefault();
      showLanding();
    });

    $$("[data-auth-mode]").forEach((b) =>
      b.addEventListener("click", () => switchAuthMode(b.dataset.authMode))
    );

    $("#form-login").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await apiFetch("/api/v1/auth/login", {
          method: "POST",
          body: JSON.stringify(Object.fromEntries(fd.entries())),
        });
        STATE.token = res.access_token;
        localStorage.setItem("shieldcra_token", STATE.token);
        closeAuthModal();
        updateNavSessionUI();
        showToast(t("toast_welcome", { name: res.user.full_name }));
        await openDashboard();
      } catch (err) {
        showToast(err.message);
      }
    });

    $("#form-register").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await apiFetch("/api/v1/auth/register", {
          method: "POST",
          body: JSON.stringify(Object.fromEntries(fd.entries())),
        });
        STATE.token = res.access_token;
        localStorage.setItem("shieldcra_token", STATE.token);
        closeAuthModal();
        updateNavSessionUI();
        showToast(t("toast_vault_created", { org: res.user.org_name }));
        await openDashboard();
      } catch (err) {
        showToast(err.message);
      }
    });

    $$("[data-dash-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.dashTab;
        $$("[data-dash-tab]").forEach((b) => b.classList.toggle("active", b === btn));
        ["vault", "enisa", "cvd", "cicd", "billing"].forEach((tab) =>
          $(`#dash-tab-${tab}`).classList.toggle("hidden", tab !== target)
        );
      });
    });

    $("#btn-verify-vault").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/vault/verify");
        const badge = $("#vault-chain-status");
        if (res.valid) {
          STATE.vaultVerifiedCount = res.checked_releases;
          badge.className = "badge badge-pass";
          badge.textContent = t("vault_verified", { count: res.checked_releases });
          showToast(t("toast_vault_ok", { count: res.checked_releases }));
        } else {
          badge.className = "badge badge-critical";
          badge.textContent = t("vault_tampered");
        }
      } catch (err) {
        showToast(err.message);
      }
    });

    $("#form-new-product").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const body = Object.fromEntries(fd.entries());
      body.support_period_years = Number(body.support_period_years || 5);
      try {
        await apiFetch("/api/v1/products", { method: "POST", body: JSON.stringify(body) });
        e.target.reset();
        showToast(t("toast_prod_added"));
        await loadDashboard();
      } catch (err) {
        showToast(err.message);
      }
    });

    $("#form-archive-release").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const productId = fd.get("product_id");
      const payload = {
        version: fd.get("version"),
        sample_id: fd.get("sample_id") || null,
        manifest_content: fd.get("manifest_content") || null,
        manifest_filename: "requirements.txt",
        online_vuln_lookup: false,
      };
      try {
        await apiFetch(`/api/v1/products/${productId}/scan`, {
          method: "POST",
          body: JSON.stringify(payload),
        });
        STATE.vaultVerifiedCount = null;
        showToast(t("toast_rel_sealed", { ver: payload.version }));
        await loadDashboard();
      } catch (err) {
        showToast(err.message);
      }
    });

    $("#form-new-incident").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const body = Object.fromEntries(fd.entries());
      body.product_id = Number(body.product_id);
      try {
        await apiFetch("/api/v1/enisa/incidents", { method: "POST", body: JSON.stringify(body) });
        e.target.reset();
        showToast(t("toast_enisa_started"));
        await loadDashboard();
      } catch (err) {
        showToast(err.message);
      }
    });

    $("#btn-rotate-key").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/org/api-key/rotate", { method: "POST" });
        const banner = $("#new-key-banner");
        banner.innerHTML = `<strong style="color:var(--emerald);">${escapeHtml(t("cicd_new_key_warn"))}</strong><br><code class="mono">${escapeHtml(res.api_key)}</code>`;
        banner.classList.remove("hidden");
        $("#cicd-key-prefix").textContent = res.prefix;
        showToast(t("toast_key_rotated"));
      } catch (err) {
        showToast(err.message);
      }
    });

    // Lanza automáticamente un escaneo de muestra inicial para mostrar valor inmediato al visitante
    runPublicScan(() =>
      apiFetch("/api/v1/public/scan/sample", {
        method: "POST",
        body: JSON.stringify({ sample_id: "iot-edge-gateway" }),
      })
    );
  }

  document.addEventListener("DOMContentLoaded", init);
})();
