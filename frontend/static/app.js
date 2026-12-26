"use strict";

const ROUTES = {
  overview: "Overview",
  cves: "Vulnerabilities",
  assets: "Assets",
  findings: "Findings",
  remediation: "Remediation",
  imports: "Imports",
  reports: "SQL Reports",
};

const state = {
  route: "overview",
  loading: false,
  error: null,
  snapshot: null,
  reports: [],
  analystCrud: false,
  analystNotice: "",
  activeReportId: "v_asset_risk_summary",
  reportParams: {},
  reportResult: null,
  reportLoading: false,
  reportError: null,
  cveFilter: { q: "", severity: "ALL", version: "ALL", sort: "score_desc" },
  assetFilter: { q: "", env: "ALL", type: "ALL", sort: "risk_desc" },
  findingFilter: { q: "", status: "ALL", verification: "ALL", env: "ALL" },
  taskFilter: { q: "", status: "ALL", analyst: "ALL" },
  lastFocusTrigger: null,
  lastMenuTrigger: null,
};

const dom = {};

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === null || val === undefined || val === false) continue;
      if (key === "className") node.className = val;
      else if (key === "text") node.textContent = String(val);
      else if (key === "percent") node.style.width = `${val}%`;
      else if (key.startsWith("on") && typeof val === "function") node.addEventListener(key.slice(2).toLowerCase(), val);
      else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== null && dv !== undefined) node.dataset[dk] = String(dv);
        }
      } else {
        node.setAttribute(key, val === true ? "" : String(val));
      }
    }
  }
  if (children !== undefined && children !== null) {
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      node.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
    }
  }
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function announce(msg) {
  if (dom.liveStatus) dom.liveStatus.textContent = msg;
}

function fmtDate(val) {
  return val ? String(val).slice(0, 10) : "None";
}

function fmtTimestamp(val) {
  return val ? String(val).replace("T", " ").replace("Z", " UTC") : "None";
}

function fmtScore(score, version) {
  if (score === null || score === undefined) return "Unscored";
  return `${Number(score).toFixed(1)}${version ? ` v${version}` : ""}`;
}

function toneFor(value) {
  const v = String(value || "").toUpperCase();
  if (v === "CRITICAL" || v === "FAILED" || v === "OVERDUE" || v === "REFUTED" || v === "FALSE_POSITIVE") return "crit";
  if (v === "HIGH" || v === "BLOCKED") return "high";
  if (v === "MEDIUM" || v === "PENDING" || v === "OPEN" || v === "ACCEPTED_RISK") return "med";
  if (v === "LOW" || v === "VERIFIED" || v === "RESOLVED" || v === "COMPLETED" || v === "SUCCEEDED") return "ok";
  return "neutral";
}

function statusMark(label) {
  const text = label === null || label === undefined || label === "" ? "UNSCORED" : String(label);
  return el("span", { className: "status-mark", dataset: { tone: toneFor(text) }, text });
}

function dualStateBracket(lifecycle, verification) {
  return el("span", { className: "dual-state", title: `Lifecycle: ${lifecycle}; Verification: ${verification}` }, [
    el("span", { className: "dual-half", dataset: { tone: toneFor(lifecycle) }, text: lifecycle }),
    el("span", { className: "dual-half", dataset: { tone: toneFor(verification) }, text: verification }),
  ]);
}

function cvssCell(score, version, severity) {
  if (score === null || score === undefined) {
    return el("div", { className: "cvss-cell" }, [
      el("span", { className: "mono", text: "NULL" }),
      el("span", { className: "cell-sub", text: "Unscored" }),
    ]);
  }
  const pct = Math.max(0, Math.min(100, (Number(score) / 10) * 100));
  return el("div", { className: "cvss-cell" }, [
    el("span", { className: "mono", text: fmtScore(score, version) }),
    el("div", { className: "cvss-track", role: "presentation" }, [
      el("div", { className: "cvss-fill", dataset: { sev: severity || "UNSCORED" }, percent: pct }),
    ]),
  ]);
}

function lineageChain(parts) {
  const nodes = [];
  parts.filter(Boolean).forEach((part, idx) => {
    if (idx > 0) nodes.push(el("span", { className: "chain-sep", "aria-hidden": "true", text: "/" }));
    nodes.push(el("span", { text: part }));
  });
  return el("div", { className: "lineage-chain", "aria-label": "Relational lineage" }, nodes);
}

function csvSafeCell(val) {
  const s = val === null || val === undefined ? "" : String(val);
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

function downloadCsv(filename, headers, rows) {
  const lines = [headers.map(csvSafeCell).join(",")];
  for (const row of rows) lines.push(row.map(csvSafeCell).join(","));
  const blob = new Blob([lines.join("\r\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  announce(`Exported ${rows.length} rows to ${filename}.`);
}

function updateConnectionUi() {
  if (state.loading) {
    dom.connDot.dataset.state = "loading";
    dom.connLabel.textContent = "Reading Oracle";
    dom.connMeta.textContent = "Read-only snapshot in progress";
    dom.refreshBtn.disabled = true;
    return;
  }
  dom.refreshBtn.disabled = false;
  if (state.error) {
    dom.connDot.dataset.state = "error";
    dom.connLabel.textContent = "Disconnected";
    dom.connMeta.textContent = "Oracle read failed";
    dom.syncStamp.textContent = "Unavailable";
    dom.footerStamp.textContent = "Connection unavailable";
    return;
  }
  if (state.snapshot) {
    const p = state.snapshot.portfolio || {};
    const stamp = fmtTimestamp(state.snapshot.fetched_at);
    dom.connDot.dataset.state = "ok";
    const mode = state.analystCrud ? "Local" : "Read only";
    dom.connLabel.textContent = `Oracle · ${mode}`;
    dom.connMeta.textContent = `${state.snapshot.container} · ${mode}`;
    dom.syncStamp.textContent = `Updated ${stamp}`;
    dom.footerStamp.textContent = `Snapshot ${stamp}`;
    dom.navCountCves.textContent = p.cves !== undefined ? ` ${p.cves}` : "";
    dom.navCountAssets.textContent = p.assets !== undefined ? ` ${p.assets}` : "";
    dom.navCountFindings.textContent = p.findings !== undefined ? ` ${p.findings}` : "";
    dom.navCountTasks.textContent = p.tasks !== undefined ? ` ${p.tasks}` : "";
  }
}

async function fetchJson(url) {
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  const data = await res.json().catch(() => { throw new Error("The local server returned an unreadable response."); });
  if (!res.ok) throw new Error(data.error || `Request failed with HTTP ${res.status}.`);
  return data;
}

async function loadAllData() {
  state.loading = true;
  state.error = null;
  updateConnectionUi();
  renderCurrentView();
  announce("Loading read-only data from Oracle.");
  try {
    const [snapshot, catalog] = await Promise.all([
      fetchJson("/api/snapshot"),
      fetchJson("/api/reports"),
    ]);
    state.snapshot = snapshot;
    state.reports = catalog.reports || [];
    state.analystCrud = catalog.analyst_crud === true;
    seedDefaultReportParams();
    announce(`Loaded ${snapshot.portfolio.cves} CVEs and ${snapshot.portfolio.assets} assets.`);
  } catch (err) {
    state.error = err.message || "Unable to read data from the local CVMS server.";
    announce(`Error: ${state.error}`);
  } finally {
    state.loading = false;
    updateConnectionUi();
    renderCurrentView();
  }
}

function seedDefaultReportParams() {
  if (!state.snapshot) return;
  const firstSw = state.snapshot.software[0] || {};
  const firstCve = (state.snapshot.findings[0] && state.snapshot.findings[0].cve_id) ||
    (state.snapshot.vulnerabilities[0] && state.snapshot.vulnerabilities[0].cve_id) || "";
  state.reportParams = {
    cpe_vendor: state.reportParams.cpe_vendor || firstSw.cpe_vendor || "",
    cpe_part: state.reportParams.cpe_part || firstSw.cpe_part || "a",
    cpe_product: state.reportParams.cpe_product || firstSw.cpe_product || "",
    cve_id: state.reportParams.cve_id || firstCve,
  };
}

function isolatePanel(panel, backdrop) {
  for (const node of document.body.children) {
    node.inert = Boolean(panel && node !== panel && node !== backdrop);
  }
}

function openMobileNav(trigger) {
  isolatePanel(dom.mobileNavSheet, dom.navBackdrop);
  state.lastMenuTrigger = trigger || document.activeElement;
  dom.mobileNavSheet.hidden = false;
  dom.navBackdrop.hidden = false;
  dom.mobileMenuBtn.setAttribute("aria-expanded", "true");
  dom.mobileCloseBtn.focus();
}

function closeMobileNav(restoreFocus) {
  if (dom.mobileNavSheet.hidden) return;
  isolatePanel();
  dom.mobileNavSheet.hidden = true;
  dom.navBackdrop.hidden = true;
  dom.mobileMenuBtn.setAttribute("aria-expanded", "false");
  if (restoreFocus && state.lastMenuTrigger && typeof state.lastMenuTrigger.focus === "function") {
    state.lastMenuTrigger.focus();
  }
  state.lastMenuTrigger = null;
}

function openDrawer({ kicker, title, content, trigger }) {
  isolatePanel(dom.detailDrawer, dom.drawerBackdrop);
  dom.drawerBody.scrollTop = 0;
  state.lastFocusTrigger = trigger || document.activeElement;
  dom.drawerKicker.textContent = kicker || "";
  dom.drawerTitle.textContent = title || "Details";
  clear(dom.drawerBody);
  dom.drawerBody.appendChild(content);
  dom.drawerBackdrop.hidden = false;
  dom.detailDrawer.hidden = false;
  dom.drawerCloseBtn.focus();
}

function closeDrawer() {
  if (dom.detailDrawer.hidden) return;
  isolatePanel();
  dom.detailDrawer.hidden = true;
  dom.drawerBackdrop.hidden = true;
  if (state.lastFocusTrigger && typeof state.lastFocusTrigger.focus === "function") {
    state.lastFocusTrigger.focus();
  }
  state.lastFocusTrigger = null;
}

function sectionHeader(eyebrowText, title, subtitle, actions) {
  return el("div", { className: "section-header page-heading" }, [
    el("div", null, [
      eyebrowText ? el("p", { className: "eyebrow", text: eyebrowText }) : null,
      el("h1", { className: "view-title", text: title }),
      subtitle ? el("p", { className: "section-subtitle", text: subtitle }) : null,
    ]),
    actions && actions.length ? el("div", { className: "header-actions" }, actions) : null,
  ]);
}

function filterSummary(count, total, noun, filter, defaults, inputId) {
  const changed = Object.keys(defaults).some((key) => filter[key] !== defaults[key]);
  return el("div", { className: "filter-meta-row" }, [
    el("span", null, [el("strong", { text: String(count) }), ` of ${total} ${noun}`]),
    changed ? el("button", {
      type: "button", className: "btn btn-secondary btn-compact", text: "Clear filters",
      onClick: () => {
        Object.assign(filter, defaults);
        renderCurrentViewPreserveFocus(inputId, 0);
        announce(`Showing all ${total} ${noun}.`);
      },
    }) : null,
  ]);
}

function loadingBlock(title) {
  return el("section", { className: "surface-frame", "aria-busy": "true" }, [
    el("div", { className: "state-panel" }, [
      el("h2", { className: "state-title", text: title || "Reading Oracle snapshot" }),
      el("p", { className: "state-text", text: "Executing a read-only SELECT transaction inside the local Oracle 11g XE container." }),
    ]),
  ]);
}

function errorBlock(message, retry = loadAllData) {
  return el("section", { className: "surface-frame state-error", role: "alert" }, [
    el("div", { className: "state-panel" }, [
      el("h2", { className: "state-title", text: "Could not read Oracle data" }),
      el("p", { className: "state-text", text: message }),
      el("button", { type: "button", className: "btn btn-primary", text: retry === loadAllData ? "Retry snapshot" : "Retry query", onClick: retry }),
    ]),
  ]);
}

function emptyBlock(title, explanation) {
  return el("div", { className: "state-panel" }, [
    el("h3", { className: "state-title", text: title }),
    el("p", { className: "state-text", text: explanation }),
  ]);
}

function buildCveDetail(vulnId) {
  const s = state.snapshot;
  const cve = s.vulnerabilities.find((v) => v.vuln_id === vulnId);
  const wrap = el("div", { className: "view-root" });
  if (!cve) return emptyBlock("CVE not found", "Refresh the snapshot to reload vulnerabilities.");

  const configs = s.applicability_configs.filter((c) => c.vuln_id === vulnId);
  const criteria = s.vuln_software.filter((c) => c.vuln_id === vulnId);
  const refs = s.vuln_references.filter((r) => r.vuln_id === vulnId);
  const findings = s.findings.filter((f) => f.vuln_id === vulnId);
  const swById = new Map(s.software.map((sw) => [sw.software_id, sw]));

  wrap.appendChild(lineageChain([
    `Run #${cve.last_applied_run_id}`,
    cve.cve_id,
    `${criteria.length} criteria`,
    `${findings.length} finding(s)`,
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: "Disclosure Record" }),
    el("div", { className: "tag-row" }, [
      statusMark(cve.severity || "UNSCORED"),
      cve.nvd_status ? el("span", { className: "tag", text: cve.nvd_status }) : null,
      el("span", { className: "tag mono", text: `CVSS ${fmtScore(cve.cvss_score, cve.cvss_version)}` }),
    ]),
    el("p", { className: "prose", text: cve.description || "No English description stored." }),
    el("dl", { className: "kv-grid" }, [
      el("div", { className: "kv-item" }, [el("dt", { text: "CVSS source" }), el("dd", { text: cve.cvss_source || "None (unscored)" })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Published (UTC)" }), el("dd", { text: fmtTimestamp(cve.published_date) })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Last modified (UTC)" }), el("dd", { text: fmtTimestamp(cve.last_modified_date) })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Revision SHA-256" }), el("dd", { className: "mono", text: cve.revision_hash })]),
    ]),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Linked Asset Findings (${findings.length})` }),
    findings.length
      ? el("div", { className: "ruled-list" }, findings.map((f) =>
          el("div", { className: "ruled-item" }, [
            el("div", { className: "exposure-head" }, [
              el("strong", { className: "mono", text: f.asset_name }),
              el("span", { className: "tag", text: f.environment }),
              dualStateBracket(f.status, f.verification_status),
            ]),
            el("span", { className: "cell-sub", text: `Detected ${fmtTimestamp(f.detected_date)}` }),
          ])))
      : el("p", { className: "prose", text: "No findings link this CVE to demo assets." }),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Projected Applicability Criteria (${criteria.length})` }),
    criteria.length
      ? el("div", { className: "ruled-list" }, criteria.map((cr) => {
          const sw = cr.software_id ? swById.get(cr.software_id) : null;
          const bounds = [];
          if (cr.version_start_incl) bounds.push(`>= ${cr.version_start_incl}`);
          if (cr.version_start_excl) bounds.push(`> ${cr.version_start_excl}`);
          if (cr.version_end_incl) bounds.push(`<= ${cr.version_end_incl}`);
          if (cr.version_end_excl) bounds.push(`< ${cr.version_end_excl}`);
          return el("div", { className: "ruled-item" }, [
            el("div", { className: "tag-row" }, [
              el("span", { className: "tag", text: cr.vulnerable_flag === "Y" ? "vulnerable=true" : "vulnerable=false" }),
              sw ? el("span", { className: "tag mono", text: `${sw.cpe_vendor}/${sw.cpe_product}` }) : el("span", { className: "tag", text: "unlinked CPE" }),
              bounds.length ? el("span", { className: "tag mono", text: bounds.join(" and ") }) : null,
            ]),
            el("div", { className: "mono", text: cr.cpe_uri }),
            el("span", { className: "cell-sub mono", text: cr.criterion_path }),
          ]);
        }))
      : el("p", { className: "prose", text: "No projected criteria rows exist." }),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Original Applicability CLOBs (${configs.length})` }),
    configs.length
      ? el("div", { className: "ruled-list" }, configs.map((cfg) => {
          let formatted = cfg.original_config || "";
          try { formatted = JSON.stringify(JSON.parse(formatted), null, 2); } catch (_e) {}
          return el("div", { className: "ruled-item" }, [
            el("span", { className: "cell-sub mono", text: `config_ordinal = ${cfg.config_ordinal}` }),
            el("pre", { className: "code-block", text: formatted }),
          ]);
        }))
      : el("p", { className: "prose", text: "No configuration CLOBs stored." }),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `References (${refs.length})` }),
    refs.length
      ? el("div", { className: "ruled-list" }, refs.map((ref) => {
          const safe = /^https?:\/\//i.test(ref.reference_url) || /^ftp:\/\//i.test(ref.reference_url);
          return el("div", { className: "ruled-item" }, [
            safe
              ? el("a", { href: ref.reference_url, target: "_blank", rel: "noopener noreferrer", className: "mono", text: ref.reference_url })
              : el("span", { className: "mono", text: ref.reference_url }),
            el("div", { className: "tag-row" }, [
              el("span", { className: "cell-sub", text: ref.reference_source }),
              ...(ref.tags || []).map((t) => el("span", { className: "tag", text: t })),
            ]),
          ]);
        }))
      : el("p", { className: "prose", text: "No references recorded." }),
  ]));

  return wrap;
}

function buildAssetDetail(assetId) {
  const s = state.snapshot;
  const asset = s.assets.find((a) => a.asset_id === assetId);
  const wrap = el("div", { className: "view-root" });
  if (!asset) return emptyBlock("Asset not found", "Refresh the snapshot to reload inventory.");

  const installs = s.asset_software.filter((i) => i.asset_id === assetId);
  const findings = s.findings.filter((f) => f.asset_id === assetId);
  const tasks = s.remediations.filter((r) => r.asset_id === assetId);

  wrap.appendChild(lineageChain([
    asset.environment,
    asset.asset_name,
    `${installs.length} install(s)`,
    `${findings.length} finding(s)`,
    `${tasks.length} task(s)`,
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: "Fictional Inventory Profile" }),
    el("dl", { className: "kv-grid" }, [
      el("div", { className: "kv-item" }, [el("dt", { text: "Type" }), el("dd", { text: asset.asset_type })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Department" }), el("dd", { text: asset.department || "Unspecified" })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Documentation IP" }), el("dd", { className: "mono", text: asset.ip_address || "None" })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Unresolved / pending" }), el("dd", { className: "mono", text: `${asset.unresolved_findings} / ${asset.pending_review}` })]),
    ]),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Installed Software (${installs.length})` }),
    installs.length
      ? el("div", { className: "ruled-list" }, installs.map((inst) =>
          el("div", { className: "ruled-item" }, [
            el("div", { className: "tag-row" }, [
              el("strong", { className: "mono", text: `${inst.cpe_vendor}/${inst.cpe_product}` }),
              el("span", { className: "tag mono", text: `slot: ${inst.installation_slot}` }),
              inst.installed_version ? el("span", { className: "tag mono", text: inst.installed_version }) : null,
            ]),
            el("span", { className: "cell-sub mono", text: inst.observed_cpe || "No observed CPE" }),
          ])))
      : el("p", { className: "prose", text: "No software installations recorded on this asset." }),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Findings (${findings.length})` }),
    findings.length
      ? el("div", { className: "ruled-list" }, findings.map((f) =>
          el("div", { className: "ruled-item" }, [
            el("div", { className: "tag-row" }, [
              el("strong", { className: "mono", text: f.cve_id }),
              statusMark(f.severity || "UNSCORED"),
              dualStateBracket(f.status, f.verification_status),
            ]),
            el("span", { className: "cell-sub mono", text: `CVSS ${fmtScore(f.cvss_score, f.cvss_version)}` }),
          ])))
      : el("p", { className: "prose", text: "No findings linked to this asset." }),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Remediation Tasks (${tasks.length})` }),
    tasks.length
      ? el("div", { className: "ruled-list" }, tasks.map((t) =>
          el("div", { className: "ruled-item" }, [
            el("div", { className: "exposure-head" }, [
              el("strong", { className: "mono", text: `Task #${t.remediation_id}` }),
              statusMark(t.is_overdue ? "OVERDUE" : t.status),
              el("span", { className: "cell-sub mono", text: `Due ${fmtDate(t.due_date)}` }),
            ]),
            el("p", { className: "prose", text: t.action_taken || "No action recorded." }),
            el("span", { className: "cell-sub", text: `Analyst: ${t.analyst_name || "Unassigned"}` }),
          ])))
      : el("p", { className: "prose", text: "No remediation tasks linked to this asset." }),
  ]));

  return wrap;
}

function buildFindingDetail(findingId) {
  const s = state.snapshot;
  const f = s.findings.find((item) => item.asset_vuln_id === findingId);
  const wrap = el("div", { className: "view-root" });
  if (!f) return emptyBlock("Finding not found", "Refresh the snapshot to reload findings.");

  const evidence = s.finding_evidence.filter((e) => e.asset_vuln_id === findingId);
  const tasks = s.remediations.filter((r) => r.asset_vuln_id === findingId);

  wrap.appendChild(lineageChain([
    f.cve_id,
    f.asset_name,
    f.status,
    f.verification_status,
    `${evidence.length} evidence`,
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: "Dual-State Record" }),
    el("div", { className: "tag-row" }, [
      dualStateBracket(f.status, f.verification_status),
      statusMark(f.severity || "UNSCORED"),
      el("span", { className: "tag", text: f.environment }),
    ]),
    el("dl", { className: "kv-grid" }, [
      el("div", { className: "kv-item" }, [el("dt", { text: "CVSS" }), el("dd", { className: "mono", text: fmtScore(f.cvss_score, f.cvss_version) })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Detected (UTC)" }), el("dd", { text: fmtTimestamp(f.detected_date) })]),
      el("div", { className: "kv-item" }, [el("dt", { text: "Last verified (UTC)" }), el("dd", { text: fmtTimestamp(f.last_verified_date) })]),
    ]),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Immutable Evidence (${evidence.length})` }),
    evidence.length
      ? el("div", { className: "ruled-list" }, evidence.map((ev) =>
          el("div", { className: "ruled-item" }, [
            el("div", { className: "tag-row" }, [
              statusMark(ev.disposition),
              el("span", { className: "tag mono", text: `run #${ev.run_id}` }),
              el("span", { className: "cell-sub", text: ev.reviewer_name || "Reviewer unrecorded" }),
            ]),
            el("p", { className: "prose", text: ev.explanation }),
            el("span", { className: "cell-sub mono", text: ev.source_locator }),
            el("pre", { className: "code-block", text: ev.inventory_snapshot }),
          ])))
      : el("p", { className: "prose", text: "No evidence rows recorded for this finding." }),
  ]));

  wrap.appendChild(el("div", { className: "detail-block" }, [
    el("h3", { text: `Remediation Tasks (${tasks.length})` }),
    tasks.length
      ? el("div", { className: "ruled-list" }, tasks.map((t) =>
          el("div", { className: "ruled-item" }, [
            el("div", { className: "exposure-head" }, [
              el("strong", { className: "mono", text: `Task #${t.remediation_id}` }),
              statusMark(t.is_overdue ? "OVERDUE" : t.status),
              el("span", { className: "cell-sub mono", text: `Due ${fmtDate(t.due_date)}` }),
            ]),
            el("p", { className: "prose", text: t.action_taken || "None" }),
            el("span", { className: "cell-sub", text: `Assigned: ${t.analyst_name || "Unassigned"}` }),
          ])))
      : el("p", { className: "prose", text: "No tasks exist for this finding." }),
  ]));

  return wrap;
}

function renderOverviewView() {
  const s = state.snapshot;
  const p = s.portfolio || {};
  const unresolved = s.findings.filter((f) => f.status === "OPEN" || f.status === "IN_PROGRESS");
  const maxUnresolved = Math.max(1, ...s.assets.map((a) => Number(a.unresolved_findings) || 0));
  const maxBucket = Math.max(1, ...s.severity_buckets.map((b) => Number(b.cve_count) || 0));
  const latestRun = s.import_runs[0] || null;
  const evCount = new Map();
  for (const e of s.finding_evidence) evCount.set(e.asset_vuln_id, (evCount.get(e.asset_vuln_id) || 0) + 1);

  const ranked = [...s.assets].sort((a, b) => b.unresolved_findings - a.unresolved_findings);
  const affected = ranked.filter((asset) => asset.unresolved_findings > 0).length;

  const frag = document.createDocumentFragment();

  frag.appendChild(el("section", { className: "briefing-band", "aria-labelledby": "overview-h1" }, [
    el("div", null, [
      el("p", { className: "eyebrow", text: "Northbridge Research · Demo inventory" }),
      el("h1", { id: "overview-h1", className: "display-title" }, [
        el("span", { className: "finding-total", text: String(unresolved.length) }),
        ` unresolved finding${unresolved.length === 1 ? "" : "s"}`,
      ]),
      el("p", { className: "lead-copy" }, [
        el("strong", { text: String(p.unresolved_verified) }), " verified · ",
        el("strong", { text: String(p.unresolved_pending_review) }), " pending review",
      ]),
      el("div", { className: "action-row" }, [
        el("a", { href: "#findings", className: "btn btn-primary", text: "Inspect findings" }),
        el("a", { href: "#reports", className: "btn btn-secondary", text: "Open SQL reports" }),
      ]),
      el("h2", { className: "asset-label", text: `Unresolved by asset · ${affected} of ${ranked.length} affected` }),
      el("div", { className: "asset-index", role: "group", "aria-label": "Inspect assets by unresolved finding count" },
        ranked.map((asset) => el("button", {
          type: "button", className: "asset-key", dataset: { affected: asset.unresolved_findings > 0 },
          title: asset.asset_name, "aria-label": `${asset.asset_name}, unresolved findings: ${asset.unresolved_findings}`,
          onClick: (event) => openDrawer({ kicker: asset.environment, title: asset.asset_name, content: buildAssetDetail(asset.asset_id), trigger: event.currentTarget }),
        }, [el("span", { text: asset.asset_name.replace(/^demo-/, "") }), el("strong", { text: String(asset.unresolved_findings) })]))),
    ]),
    el("section", { className: "severity-ledger", "aria-label": "CVEs by severity" }, [
      el("div", { className: "section-header" }, [
        el("h2", { className: "section-title", text: "CVEs by severity" }),
        el("a", { href: "#cves", className: "btn btn-secondary btn-compact", text: `All ${p.cves} CVEs`,
          onClick: () => { state.cveFilter = { ...state.cveFilter, q: "", severity: "ALL", version: "ALL" }; } }),
      ]),
      ...["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"].map((severity) => {
        const count = Number(s.severity_buckets.find((b) => b.severity === severity)?.cve_count || 0);
        return el("button", {
          type: "button", className: "severity-item", disabled: !count,
          "aria-label": `View ${count} ${severity} CVEs`,
          onClick: () => {
            state.cveFilter = { ...state.cveFilter, q: "", severity, version: "ALL" };
            window.location.hash = "cves";
          },
        }, [
          statusMark(severity),
          el("span", { className: "bar-track" }, [
            el("span", { className: "bar-fill", dataset: { sev: severity }, percent: count / maxBucket * 100 }),
          ]),
          el("span", { className: "num", text: String(count) }),
        ]);
      }),
    ]),
  ]));

  const triage = el("section", { className: "surface-frame", "aria-labelledby": "triage-title" }, [
    el("div", { className: "frame-bar" }, [
      el("div", null, [
        el("h2", { id: "triage-title", className: "frame-title", text: "Finding evidence" }),
        el("p", { className: "frame-meta", text: "Select an asset and CVE pair to inspect the evidence behind the finding." }),
      ]),
      el("a", { href: "#findings", className: "btn btn-secondary btn-compact", text: "All findings" }),
    ]),
  ]);
  if (!unresolved.length) {
    triage.appendChild(emptyBlock("No unresolved findings", "No asset currently holds an OPEN or IN_PROGRESS finding."));
  } else {
    triage.appendChild(el("span", { className: "scroll-hint", text: "Scroll horizontally to see all columns." }));
    triage.appendChild(el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": "Active unresolved findings" }, [
      el("table", { className: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "Asset / CVE" }),
            el("th", { text: "Environment" }),
            el("th", { text: "Severity" }),
            el("th", { className: "num", text: "CVSS" }),
            el("th", { text: "Lifecycle | Verification" }),
            el("th", { className: "num", text: "Evidence" }),
          ]),
        ]),
        el("tbody", null, unresolved.map((f) => el("tr", null, [
          el("td", null, [
            el("button", {
              type: "button",
              className: "row-btn mono",
              text: `${f.asset_name} / ${f.cve_id}`,
              onClick: (ev) => openDrawer({
                kicker: "Finding & Evidence",
                title: `${f.asset_name} : ${f.cve_id}`,
                content: buildFindingDetail(f.asset_vuln_id),
                trigger: ev.currentTarget,
              }),
            }),
            el("span", { className: "cell-sub", text: `Detected ${fmtDate(f.detected_date)}` }),
          ]),
          el("td", null, [el("span", { className: "tag", text: f.environment })]),
          el("td", null, [statusMark(f.severity || "UNSCORED")]),
          el("td", { className: "num" }, [cvssCell(f.cvss_score, f.cvss_version, f.severity)]),
          el("td", null, [dualStateBracket(f.status, f.verification_status)]),
          el("td", { className: "num mono", text: String(evCount.get(f.asset_vuln_id) || 0) }),
        ]))),
      ]),
    ]));
  }
  frag.appendChild(triage);

  // Unboxed hairline-ruled split section for asset exposure + severity + import accounting.
  frag.appendChild(el("div", { className: "editorial-split" }, [
    el("section", { "aria-labelledby": "asset-exposure-title" }, [
      el("div", { className: "section-header" }, [
        el("div", null, [
          el("h2", { id: "asset-exposure-title", className: "section-title", text: "Asset Exposure Ledger" }),
          el("p", { className: "section-subtitle", text: "Unresolved findings from V_ASSET_RISK_SUMMARY" }),
        ]),
        el("a", { href: "#assets", className: "btn btn-secondary btn-compact", text: "Full inventory" }),
      ]),
      el("div", { className: "exposure-list" }, ranked.map((a) => {
        const pct = a.unresolved_findings > 0 ? Math.round((a.unresolved_findings / maxUnresolved) * 100) : 0;
        return el("div", { className: "exposure-row" }, [
          el("div", { className: "exposure-main" }, [
            el("div", { className: "exposure-head" }, [
              el("button", {
                type: "button",
                className: "row-btn mono",
                text: a.asset_name,
                onClick: (ev) => openDrawer({
                  kicker: `Asset (${a.asset_type})`,
                  title: a.asset_name,
                  content: buildAssetDetail(a.asset_id),
                  trigger: ev.currentTarget,
                }),
              }),
              el("span", { className: "tag", text: a.environment }),
            ]),
            el("div", { className: "exposure-bar-wrap", role: "presentation" }, [
              el("div", { className: "exposure-bar-fill", percent: pct }),
            ]),
          ]),
          el("div", { className: "exposure-metrics" }, [
            el("div", { text: `${a.unresolved_findings} open` }),
            el("span", { className: "cell-sub", text: `${a.open_tasks} task${a.open_tasks === 1 ? "" : "s"}` }),
          ]),
        ]);
      })),
    ]),

    el("section", { "aria-label": "Oracle snapshot" }, [
      el("h2", { className: "section-title", text: "Snapshot totals" }),
      el("div", { className: "lineage-ledger" }, [
        ["Applicability criteria", p.criteria_rows, "#cves"],
        ["Software installations", p.installations, "#assets"],
        ["Evidence records", p.evidence_rows, "#findings"],
        ["Open tasks", p.open_tasks, "#remediation"],
      ].map(([label, count, href]) => el("a", { className: "lineage-row", href }, [
        el("span", { className: "lineage-name", text: label }),
        el("span", { className: "lineage-count", text: String(count) }),
      ]))),
      el("div", { className: "reconcile-block" }, [
        el("h3", { className: "section-title", text: latestRun ? `Latest Import Run #${latestRun.run_id}` : "Latest Import Run" }),
        latestRun
          ? el("div", null, [
              el("div", { className: "tag-row" }, [
                statusMark(latestRun.status),
                el("span", { className: "cell-sub", text: fmtTimestamp(latestRun.started_at) }),
              ]),
              el("div", { className: "reconcile-eq" }, [
                el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latestRun.retrieved_count) }), el("span", { className: "eq-lbl", text: "Retrieved" })]),
                el("span", { className: "eq-op", text: "=" }),
                el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latestRun.accepted_count) }), el("span", { className: "eq-lbl", text: "Accepted" })]),
                el("span", { className: "eq-op", text: "+" }),
                el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latestRun.rejected_count) }), el("span", { className: "eq-lbl", text: "Rejected" })]),
                el("span", { className: "eq-op", text: "|" }),
                el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latestRun.applied_count) }), el("span", { className: "eq-lbl", text: "Applied" })]),
              ]),
            ])
          : el("p", { className: "prose", text: "No import runs recorded yet." }),
      ]),
    ]),
  ]));

  return frag;
}

function renderCvesView() {
  const s = state.snapshot;
  const f = state.cveFilter;
  const q = f.q.trim().toLowerCase();
  const criteriaCount = new Map();
  const refCount = new Map();
  const findingCount = new Map();
  for (const c of s.vuln_software) criteriaCount.set(c.vuln_id, (criteriaCount.get(c.vuln_id) || 0) + 1);
  for (const r of s.vuln_references) refCount.set(r.vuln_id, (refCount.get(r.vuln_id) || 0) + 1);
  for (const fn of s.findings) findingCount.set(fn.vuln_id, (findingCount.get(fn.vuln_id) || 0) + 1);

  const list = s.vulnerabilities.filter((v) => {
    const sev = v.severity || "UNSCORED";
    const ver = v.cvss_version || "UNSCORED";
    if (f.severity !== "ALL" && sev !== f.severity) return false;
    if (f.version !== "ALL" && ver !== f.version) return false;
    if (q && !`${v.cve_id} ${v.description || ""} ${v.nvd_status || ""} ${sev}`.toLowerCase().includes(q)) return false;
    return true;
  });

  list.sort((a, b) => {
    if (f.sort === "cve_asc") return a.cve_id.localeCompare(b.cve_id);
    if (f.sort === "pub_desc") return (b.published_date || "").localeCompare(a.published_date || "");
    if (f.sort === "score_asc") {
      return (a.cvss_score === null ? Infinity : Number(a.cvss_score)) - (b.cvss_score === null ? Infinity : Number(b.cvss_score)) || a.cve_id.localeCompare(b.cve_id);
    }
    return (b.cvss_score === null ? -1 : Number(b.cvss_score)) - (a.cvss_score === null ? -1 : Number(a.cvss_score)) || a.cve_id.localeCompare(b.cve_id);
  });

  const versions = Array.from(new Set(s.vulnerabilities.map((v) => v.cvss_version || "UNSCORED"))).sort();
  const frag = document.createDocumentFragment();
  frag.appendChild(sectionHeader(
    "NVD",
    "Vulnerabilities",
    null,
    [
      el("button", {
        type: "button",
        className: "btn btn-secondary btn-compact",
        text: "Export CSV",
        disabled: list.length === 0,
        onClick: () => downloadCsv(
          "cvms-vulnerabilities.csv",
          ["cve_id", "severity", "cvss_score", "cvss_version", "nvd_status", "published_date", "criteria_count", "finding_count", "reference_count"],
          list.map((v) => [
            v.cve_id, v.severity || "UNSCORED", v.cvss_score === null ? "" : v.cvss_score,
            v.cvss_version || "", v.nvd_status || "", fmtDate(v.published_date),
            criteriaCount.get(v.vuln_id) || 0, findingCount.get(v.vuln_id) || 0, refCount.get(v.vuln_id) || 0,
          ])
        ),
      }),
    ]
  ));

  const frame = el("section", { className: "surface-frame" });
  frame.appendChild(el("div", { className: "filter-bar" }, [
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "cve-q", text: "Search CVE or description" }),
      el("input", {
        id: "cve-q", type: "search", className: "input", placeholder: "e.g. CVE-1999-0095 or sendmail", value: f.q,
        onInput: (e) => { state.cveFilter.q = e.target.value; renderCurrentViewPreserveFocus("cve-q", e.target.selectionStart); },
      }),
    ]),
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "cve-sev", text: "Severity" }),
      el("select", { id: "cve-sev", className: "select", onChange: (e) => { state.cveFilter.severity = e.target.value; renderCurrentView(); } },
        ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED"].map((sv) =>
          el("option", { value: sv, selected: f.severity === sv, text: sv === "ALL" ? "All severities" : sv }))),
    ]),
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "cve-ver", text: "CVSS version" }),
      el("select", { id: "cve-ver", className: "select", onChange: (e) => { state.cveFilter.version = e.target.value; renderCurrentView(); } }, [
        el("option", { value: "ALL", selected: f.version === "ALL", text: "All versions" }),
        ...versions.map((ver) => el("option", { value: ver, selected: f.version === ver, text: ver === "UNSCORED" ? "Unscored" : `v${ver}` })),
      ]),
    ]),
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "cve-sort", text: "Sort order" }),
      el("select", { id: "cve-sort", className: "select", onChange: (e) => { state.cveFilter.sort = e.target.value; renderCurrentView(); } }, [
        el("option", { value: "score_desc", selected: f.sort === "score_desc", text: "CVSS score (high to low)" }),
        el("option", { value: "score_asc", selected: f.sort === "score_asc", text: "CVSS score (low to high)" }),
        el("option", { value: "cve_asc", selected: f.sort === "cve_asc", text: "CVE ID (A to Z)" }),
        el("option", { value: "pub_desc", selected: f.sort === "pub_desc", text: "Published date (newest)" }),
      ]),
    ]),
  ]));

  frame.appendChild(filterSummary(list.length, s.vulnerabilities.length, "CVEs", f,
    { q: "", severity: "ALL", version: "ALL", sort: "score_desc" }, "cve-q"));

  if (!list.length) {
    frame.appendChild(emptyBlock("No matching vulnerabilities", "Clear or adjust the filters to display imported CVEs."));
  } else {
    frame.appendChild(el("span", { className: "scroll-hint", text: "Scroll table horizontally to view all columns." }));
    frame.appendChild(el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": "Vulnerabilities table" }, [
      el("table", { className: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "CVE ID" }),
            el("th", { text: "Severity" }),
            el("th", { className: "num", text: "CVSS" }),
            el("th", { text: "Description" }),
            el("th", { text: "Published" }),
            el("th", { className: "num", text: "Criteria" }),
            el("th", { className: "num", text: "Findings" }),
            el("th", { className: "num", text: "Refs" }),
          ]),
        ]),
        el("tbody", null, list.map((v) => el("tr", null, [
          el("td", null, [
            el("button", {
              type: "button", className: "row-btn mono", text: v.cve_id,
              onClick: (ev) => openDrawer({
                kicker: `Disclosure (${v.nvd_status || "NVD"})`,
                title: v.cve_id,
                content: buildCveDetail(v.vuln_id),
                trigger: ev.currentTarget,
              }),
            }),
            el("span", { className: "cell-sub", text: v.nvd_status || "Unrecorded" }),
          ]),
          el("td", null, [statusMark(v.severity || "UNSCORED")]),
          el("td", { className: "num" }, [cvssCell(v.cvss_score, v.cvss_version, v.severity)]),
          el("td", { className: "cell-wrap", text: (v.description || "").slice(0, 140) + ((v.description || "").length > 140 ? "..." : "") }),
          el("td", { className: "mono", text: fmtDate(v.published_date) }),
          el("td", { className: "num mono", text: String(criteriaCount.get(v.vuln_id) || 0) }),
          el("td", { className: "num mono", text: String(findingCount.get(v.vuln_id) || 0) }),
          el("td", { className: "num mono", text: String(refCount.get(v.vuln_id) || 0) }),
        ]))),
      ]),
    ]));
  }
  frag.appendChild(frame);
  return frag;
}

function renderAssetsView() {
  const s = state.snapshot;
  const f = state.assetFilter;
  const q = f.q.trim().toLowerCase();
  const types = Array.from(new Set(s.assets.map((a) => a.asset_type))).sort();
  const installCount = new Map();
  for (const i of s.asset_software) installCount.set(i.asset_id, (installCount.get(i.asset_id) || 0) + 1);

  const list = s.assets.filter((a) => {
    if (f.env !== "ALL" && a.environment !== f.env) return false;
    if (f.type !== "ALL" && a.asset_type !== f.type) return false;
    if (q && !`${a.asset_name} ${a.department || ""} ${a.ip_address || ""} ${a.asset_type}`.toLowerCase().includes(q)) return false;
    return true;
  });
  list.sort((a, b) => f.sort === "name_asc"
    ? a.asset_name.localeCompare(b.asset_name)
    : (b.unresolved_findings - a.unresolved_findings) || (b.overdue_tasks - a.overdue_tasks) || a.asset_name.localeCompare(b.asset_name));

  const frag = document.createDocumentFragment();
  frag.appendChild(sectionHeader(
    "Northbridge Research",
    "Assets & Inventory",
    null,
    [
      el("button", {
        type: "button", className: "btn btn-secondary btn-compact", text: "Export CSV", disabled: list.length === 0,
        onClick: () => downloadCsv(
          "cvms-assets.csv",
          ["asset_name", "environment", "asset_type", "department", "ip_address", "installations", "total_findings", "unresolved_findings", "pending_review", "open_tasks", "overdue_tasks"],
          list.map((a) => [a.asset_name, a.environment, a.asset_type, a.department || "", a.ip_address || "",
            installCount.get(a.asset_id) || 0, a.total_findings, a.unresolved_findings, a.pending_review, a.open_tasks, a.overdue_tasks])
        ),
      }),
    ]
  ));

  const filterFrame = el("div", { className: "surface-frame" }, [
    el("div", { className: "filter-bar" }, [
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "asset-q", text: "Search asset, department, or IP" }),
        el("input", {
          id: "asset-q", type: "search", className: "input", placeholder: "e.g. demo-mail or Operations", value: f.q,
          onInput: (e) => { state.assetFilter.q = e.target.value; renderCurrentViewPreserveFocus("asset-q", e.target.selectionStart); },
        }),
      ]),
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "asset-env", text: "Environment" }),
        el("select", { id: "asset-env", className: "select", onChange: (e) => { state.assetFilter.env = e.target.value; renderCurrentView(); } },
          ["ALL", "PRODUCTION", "DEVELOPMENT"].map((env) => el("option", { value: env, selected: f.env === env, text: env === "ALL" ? "All environments" : env }))),
      ]),
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "asset-type", text: "Asset type" }),
        el("select", { id: "asset-type", className: "select", onChange: (e) => { state.assetFilter.type = e.target.value; renderCurrentView(); } }, [
          el("option", { value: "ALL", selected: f.type === "ALL", text: "All types" }),
          ...types.map((t) => el("option", { value: t, selected: f.type === t, text: t })),
        ]),
      ]),
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "asset-sort", text: "Sort order" }),
        el("select", { id: "asset-sort", className: "select", onChange: (e) => { state.assetFilter.sort = e.target.value; renderCurrentView(); } }, [
          el("option", { value: "risk_desc", selected: f.sort === "risk_desc", text: "Exposure (highest first)" }),
          el("option", { value: "name_asc", selected: f.sort === "name_asc", text: "Asset name (A to Z)" }),
        ]),
      ]),
    ]),
  ]);
  filterFrame.appendChild(filterSummary(list.length, s.assets.length, "assets", f,
    { q: "", env: "ALL", type: "ALL", sort: "risk_desc" }, "asset-q"));
  frag.appendChild(filterFrame);

  if (!list.length) {
    frag.appendChild(el("div", { className: "surface-frame" }, [emptyBlock("No matching assets", "Clear filters to show the full inventory.")]));
    return frag;
  }

  // Group assets cleanly by environment (PRODUCTION before DEVELOPMENT).
  const envs = ["PRODUCTION", "DEVELOPMENT", ...Array.from(new Set(list.map((a) => a.environment))).filter((e) => e !== "PRODUCTION" && e !== "DEVELOPMENT")];
  for (const env of envs) {
    const group = list.filter((a) => a.environment === env);
    if (!group.length) continue;
    frag.appendChild(el("section", { className: "env-group" }, [
      el("h2", { className: "env-heading" }, [
        document.createTextNode(env),
        el("span", { className: "env-count", text: `${group.length} asset(s)` }),
      ]),
      el("div", { className: "surface-frame" }, [
        el("span", { className: "scroll-hint", text: "Scroll table horizontally to view all columns." }),
        el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": `${env} assets` }, [
          el("table", { className: "data-table" }, [
            el("thead", null, [
              el("tr", null, [
                el("th", { text: "Asset" }),
                el("th", { text: "Department / IP" }),
                el("th", { className: "num", text: "Installed" }),
                el("th", { className: "num", text: "Findings" }),
                el("th", { className: "num", text: "Unresolved" }),
                el("th", { className: "num", text: "Open tasks" }),
                el("th", { className: "num", text: "Overdue" }),
              ]),
            ]),
            el("tbody", null, group.map((a) => el("tr", null, [
              el("td", null, [
                el("button", {
                  type: "button", className: "row-btn mono", text: a.asset_name,
                  onClick: (ev) => openDrawer({
                    kicker: `Asset (${a.asset_type})`,
                    title: a.asset_name,
                    content: buildAssetDetail(a.asset_id),
                    trigger: ev.currentTarget,
                  }),
                }),
                el("span", { className: "cell-sub", text: a.asset_type }),
              ]),
              el("td", null, [
                el("span", { text: a.department || "Unspecified" }),
                el("span", { className: "cell-sub mono", text: a.ip_address || "No IP" }),
              ]),
              el("td", { className: "num mono", text: String(installCount.get(a.asset_id) || 0) }),
              el("td", { className: "num mono", text: String(a.total_findings) }),
              el("td", { className: "num mono", text: String(a.unresolved_findings) }),
              el("td", { className: "num mono", text: String(a.open_tasks) }),
              el("td", { className: "num mono", text: String(a.overdue_tasks) }),
            ]))),
          ]),
        ]),
      ]),
    ]));
  }
  return frag;
}

function renderFindingsView() {
  const s = state.snapshot;
  const f = state.findingFilter;
  const q = f.q.trim().toLowerCase();
  const evCount = new Map();
  for (const e of s.finding_evidence) evCount.set(e.asset_vuln_id, (evCount.get(e.asset_vuln_id) || 0) + 1);

  const list = s.findings.filter((item) => {
    if (f.status !== "ALL" && item.status !== f.status) return false;
    if (f.verification !== "ALL" && item.verification_status !== f.verification) return false;
    if (f.env !== "ALL" && item.environment !== f.env) return false;
    if (q && !`${item.asset_name} ${item.cve_id} ${item.status} ${item.verification_status}`.toLowerCase().includes(q)) return false;
    return true;
  });

  const frag = document.createDocumentFragment();
  frag.appendChild(sectionHeader(
    null,
    "Findings & Evidence",
    null,
    [
      el("button", {
        type: "button", className: "btn btn-secondary btn-compact", text: "Export CSV", disabled: list.length === 0,
        onClick: () => downloadCsv(
          "cvms-findings.csv",
          ["asset_name", "environment", "cve_id", "severity", "cvss_score", "cvss_version", "lifecycle_status", "verification_status", "evidence_rows", "detected_date"],
          list.map((x) => [x.asset_name, x.environment, x.cve_id, x.severity || "UNSCORED",
            x.cvss_score === null ? "" : x.cvss_score, x.cvss_version || "", x.status, x.verification_status,
            evCount.get(x.asset_vuln_id) || 0, fmtDate(x.detected_date)])
        ),
      }),
    ]
  ));

  const frame = el("section", { className: "surface-frame" });
  frame.appendChild(el("div", { className: "filter-bar" }, [
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "find-q", text: "Search asset or CVE" }),
      el("input", {
        id: "find-q", type: "search", className: "input", placeholder: "e.g. demo-mail-prod or CVE-1999", value: f.q,
        onInput: (e) => { state.findingFilter.q = e.target.value; renderCurrentViewPreserveFocus("find-q", e.target.selectionStart); },
      }),
    ]),
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "find-status", text: "Lifecycle" }),
      el("select", { id: "find-status", className: "select", onChange: (e) => { state.findingFilter.status = e.target.value; renderCurrentView(); } },
        ["ALL", "OPEN", "IN_PROGRESS", "RESOLVED", "ACCEPTED_RISK", "FALSE_POSITIVE"].map((st) =>
          el("option", { value: st, selected: f.status === st, text: st === "ALL" ? "All lifecycle states" : st }))),
    ]),
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "find-ver", text: "Verification" }),
      el("select", { id: "find-ver", className: "select", onChange: (e) => { state.findingFilter.verification = e.target.value; renderCurrentView(); } },
        ["ALL", "PENDING", "VERIFIED", "REFUTED"].map((st) =>
          el("option", { value: st, selected: f.verification === st, text: st === "ALL" ? "All verification states" : st }))),
    ]),
    el("div", { className: "field" }, [
      el("label", { className: "field-label", for: "find-env", text: "Environment" }),
      el("select", { id: "find-env", className: "select", onChange: (e) => { state.findingFilter.env = e.target.value; renderCurrentView(); } },
        ["ALL", "PRODUCTION", "DEVELOPMENT"].map((st) =>
          el("option", { value: st, selected: f.env === st, text: st === "ALL" ? "All environments" : st }))),
    ]),
  ]));

  frame.appendChild(filterSummary(list.length, s.findings.length, "findings", f,
    { q: "", status: "ALL", verification: "ALL", env: "ALL" }, "find-q"));

  if (!list.length) {
    frame.appendChild(emptyBlock("No findings match", "Clear filters to display all findings."));
  } else {
    frame.appendChild(el("span", { className: "scroll-hint", text: "Scroll table horizontally to view all columns." }));
    frame.appendChild(el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": "Findings table" }, [
      el("table", { className: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "Asset / CVE" }),
            el("th", { text: "Environment" }),
            el("th", { text: "Severity" }),
            el("th", { className: "num", text: "CVSS" }),
            el("th", { text: "Lifecycle | Verification" }),
            el("th", { className: "num", text: "Evidence" }),
            el("th", { text: "Detected" }),
          ]),
        ]),
        el("tbody", null, list.map((item) => el("tr", null, [
          el("td", null, [
            el("button", {
              type: "button", className: "row-btn mono", text: `${item.asset_name} / ${item.cve_id}`,
              onClick: (ev) => openDrawer({
                kicker: "Evidence Review",
                title: `${item.asset_name} : ${item.cve_id}`,
                content: buildFindingDetail(item.asset_vuln_id),
                trigger: ev.currentTarget,
              }),
            }),
          ]),
          el("td", null, [el("span", { className: "tag", text: item.environment })]),
          el("td", null, [statusMark(item.severity || "UNSCORED")]),
          el("td", { className: "num" }, [cvssCell(item.cvss_score, item.cvss_version, item.severity)]),
          el("td", null, [dualStateBracket(item.status, item.verification_status)]),
          el("td", { className: "num mono", text: String(evCount.get(item.asset_vuln_id) || 0) }),
          el("td", { className: "mono", text: fmtDate(item.detected_date) }),
        ]))),
      ]),
    ]));
  }
  frag.appendChild(frame);
  return frag;
}

function manageAnalyst(analyst, deleting = false) {
  const title = deleting ? "Delete analyst?" : analyst ? "Edit analyst" : "Add analyst";
  const modal = el("dialog", { className: "analyst-dialog", "aria-labelledby": "analyst-title" });
  const form = el("form", null, [el("h2", { id: "analyst-title", className: "section-title", text: title })]);
  if (deleting) {
    form.appendChild(el("p", { text: `Permanently delete ${analyst.analyst_name} (${analyst.email})? Analysts linked to tasks, evidence or history cannot be deleted. This cannot be undone.` }));
  } else {
    for (const [name, label, maxlength] of [
      ["analyst_name", "Name", 150], ["email", "Email", 150], ["specialization", "Specialization (optional)", 100],
    ]) {
      form.appendChild(el("label", { className: "field" }, [label, el("input", {
        className: "input", name, type: name === "email" ? "email" : "text",
        maxlength, required: name !== "specialization", value: analyst?.[name] || "",
      })]));
    }
  }
  const error = el("div", { className: "form-error", role: "alert" });
  const cancel = el("button", { type: "button", className: "btn btn-secondary", text: "Cancel",
    autofocus: deleting, onClick: () => modal.close() });
  const submit = el("button", { type: "submit", className: deleting ? "btn danger" : "btn btn-primary",
    text: deleting ? "Delete analyst" : analyst ? "Save changes" : "Add analyst" });
  form.append(error, el("div", { className: "header-actions" }, [cancel, submit]));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    const payload = deleting ? { confirm_email: analyst.email } : Object.fromEntries(new FormData(form));
    if (!deleting && !payload.analyst_name.trim()) {
      error.textContent = "Enter an analyst name.";
      form.elements.analyst_name.focus();
      return;
    }
    const path = analyst ? `/api/analysts/${analyst.analyst_id}` : "/api/analysts";
    submit.disabled = cancel.disabled = true;
    error.textContent = "Saving…";
    try {
      const result = await fetch(path, {
        method: deleting ? "DELETE" : analyst ? "PUT" : "POST",
        mode: "same-origin", redirect: "error",
        headers: { "Content-Type": "application/json", "X-CVMS-Request": "analyst" },
        body: JSON.stringify(payload),
      });
      const response = await result.json();
      if (!result.ok || response.ok !== true) {
        error.textContent = response.error || "Refresh to check the analyst before retrying.";
        return;
      }
      state.analystNotice = deleting ? "Analyst deleted." : analyst ? "Analyst updated." : "Analyst added.";
      if (deleting && state.taskFilter.analyst === String(analyst.analyst_id)) state.taskFilter.analyst = "ALL";
      state.reportResult = null;
      modal.close();
      await loadAllData();
      if (state.route === "remediation") document.getElementById("add-analyst")?.focus();
    } catch {
      error.textContent = "Could not confirm the change. Refresh before trying again.";
    } finally {
      submit.disabled = cancel.disabled = false;
    }
  });
  modal.addEventListener("cancel", (event) => { if (submit.disabled) event.preventDefault(); });
  modal.addEventListener("close", () => modal.remove());
  modal.appendChild(form);
  document.body.appendChild(modal);
  modal.showModal();
}

function renderRemediationView() {
  const s = state.snapshot;
  const f = state.taskFilter;
  const q = f.q.trim().toLowerCase();

  const list = s.remediations.filter((r) => {
    if (f.status === "OVERDUE" && !r.is_overdue) return false;
    else if (f.status !== "ALL" && f.status !== "OVERDUE" && r.status !== f.status) return false;
    if (f.analyst === "UNASSIGNED" && r.analyst_id !== null) return false;
    if (f.analyst !== "ALL" && f.analyst !== "UNASSIGNED" && String(r.analyst_id) !== f.analyst) return false;
    if (q && !`${r.asset_name} ${r.cve_id} ${r.analyst_name || ""} ${r.action_taken || ""}`.toLowerCase().includes(q)) return false;
    return true;
  });

  const frag = document.createDocumentFragment();
  frag.appendChild(sectionHeader(
    null,
    "Remediation",
    null,
    [
      el("button", {
        type: "button", className: "btn btn-secondary btn-compact", text: "Export CSV", disabled: list.length === 0,
        onClick: () => downloadCsv(
          "cvms-remediation.csv",
          ["remediation_id", "asset_name", "cve_id", "analyst_name", "status", "is_overdue", "assigned_date", "due_date", "completion_date", "action_taken"],
          list.map((t) => [t.remediation_id, t.asset_name, t.cve_id, t.analyst_name || "", t.status, t.is_overdue,
            fmtDate(t.assigned_date), fmtDate(t.due_date), t.completion_date || "", t.action_taken || ""])
        ),
      }),
    ]
  ));

  const canEdit = state.analystCrud && !state.error && !state.loading;
  frag.appendChild(el("section", { "aria-labelledby": "analyst-strip-title" }, [
    el("div", { className: "section-header" }, [
      el("h2", { id: "analyst-strip-title", className: "section-title", text: "Analyst workload" }),
      canEdit ? el("button", { type: "button", id: "add-analyst", className: "btn btn-primary",
        text: "Add analyst", onClick: () => manageAnalyst() }) :
        el("span", { className: "cell-sub", text: "Analyst records are read only on this connection." }),
    ]),
    state.analystNotice ? el("p", { role: "status", text: state.analystNotice }) : null,
    el("div", { className: "analyst-strip" }, s.analysts.map((a) =>
      el("div", { className: "analyst-cell" }, [
        el("div", { className: "exposure-head" }, [
          el("span", { className: "analyst-name", text: a.analyst_name }),
          statusMark(a.overdue_tasks > 0 ? `${a.overdue_tasks} OVERDUE` : "ON SCHEDULE"),
        ]),
        el("span", { className: "cell-sub", text: a.specialization || "General security" }),
        el("div", { className: "analyst-counts" }, [
          el("span", { text: `assigned ${a.assigned_tasks}` }),
          el("span", { text: `open ${a.open_tasks}` }),
          el("span", { text: `overdue ${a.overdue_tasks}` }),
        ]),
        el("span", { className: "cell-sub mono", text: a.email }),
        canEdit ? el("div", { className: "header-actions" }, [
          el("button", { type: "button", className: "btn btn-secondary", text: "Edit",
            "aria-label": `Edit ${a.analyst_name}`, onClick: () => manageAnalyst(a) }),
          el("button", { type: "button", className: "btn btn-secondary", text: "Delete",
            "aria-label": `Delete ${a.analyst_name}`, onClick: () => manageAnalyst(a, true) }),
        ]) : null,
      ]))),
  ]));

  const frame = el("section", { className: "surface-frame" }, [
    el("div", { className: "frame-bar" }, [
      el("h2", { className: "frame-title", text: `Task Ledger (${list.length})` }),
    ]),
    el("div", { className: "filter-bar" }, [
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "task-q", text: "Search asset, CVE, or action" }),
        el("input", {
          id: "task-q", type: "search", className: "input", placeholder: "e.g. mail service or Avery", value: f.q,
          onInput: (e) => { state.taskFilter.q = e.target.value; renderCurrentViewPreserveFocus("task-q", e.target.selectionStart); },
        }),
      ]),
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "task-status", text: "Status" }),
        el("select", { id: "task-status", className: "select", onChange: (e) => { state.taskFilter.status = e.target.value; renderCurrentView(); } },
          ["ALL", "PENDING", "IN_PROGRESS", "BLOCKED", "COMPLETED", "OVERDUE"].map((st) =>
            el("option", { value: st, selected: f.status === st, text: st === "ALL" ? "All statuses" : st }))),
      ]),
      el("div", { className: "field" }, [
        el("label", { className: "field-label", for: "task-analyst", text: "Analyst" }),
        el("select", { id: "task-analyst", className: "select", onChange: (e) => { state.taskFilter.analyst = e.target.value; renderCurrentView(); } }, [
          el("option", { value: "ALL", selected: f.analyst === "ALL", text: "All analysts" }),
          el("option", { value: "UNASSIGNED", selected: f.analyst === "UNASSIGNED", text: "Unassigned only" }),
          ...s.analysts.map((a) => el("option", { value: String(a.analyst_id), selected: f.analyst === String(a.analyst_id), text: a.analyst_name })),
        ]),
      ]),
    ]),
  ]);

  frame.appendChild(filterSummary(list.length, s.remediations.length, "tasks", f,
    { q: "", status: "ALL", analyst: "ALL" }, "task-q"));
  if (!list.length) {
    frame.appendChild(emptyBlock("No matching tasks", "Adjust or clear filters to show all tasks."));
  } else {
    frame.appendChild(el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": "Remediation tasks table" }, [
      el("table", { className: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "Task" }),
            el("th", { text: "Asset / CVE" }),
            el("th", { text: "Analyst" }),
            el("th", { text: "Status" }),
            el("th", { text: "Due" }),
            el("th", { text: "Action" }),
          ]),
        ]),
        el("tbody", null, list.map((t) => el("tr", null, [
          el("td", { className: "mono", text: `#${t.remediation_id}` }),
          el("td", null, [el("div", { className: "mono", text: t.asset_name }), el("span", { className: "cell-sub mono", text: t.cve_id })]),
          el("td", { text: t.analyst_name || "Unassigned" }),
          el("td", null, [statusMark(t.is_overdue ? "OVERDUE" : t.status)]),
          el("td", { className: "mono" }, [
            el("span", { text: fmtDate(t.due_date) }),
            t.completion_date ? el("span", { className: "cell-sub", text: `Done ${fmtDate(t.completion_date)}` }) : null,
          ]),
          el("td", { className: "cell-wrap", text: t.action_taken || "None" }),
        ]))),
      ]),
    ]));
  }
  frag.appendChild(frame);

  const historyCount = s.remediation_history.length;
  const histSection = el("section", { className: historyCount ? null : "surface-frame", "aria-labelledby": "hist-title" }, [
    el("div", { className: historyCount ? "section-header" : "frame-bar" }, [
      el("div", null, [
        el("h2", { id: "hist-title", className: "section-title", text: historyCount ? `Status History (${historyCount})` : "Status History" }),
        el("p", { className: "section-subtitle", text: "Each entry shows what changed for a task and when." }),
      ]),
    ]),
  ]);
  if (!historyCount) {
    histSection.appendChild(el("p", { className: "history-empty" }, [
      el("span", { className: "history-clock", "aria-hidden": "true" }),
      "No status changes yet.",
    ]));
  } else {
    histSection.appendChild(el("div", { className: "surface-frame" }, [
      el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": "Remediation history table" }, [
        el("table", { className: "data-table" }, [
          el("thead", null, [
            el("tr", null, [
              el("th", { text: "Changed (UTC)" }),
              el("th", { text: "Task" }),
              el("th", { text: "Transition" }),
              el("th", { text: "Actor" }),
              el("th", { text: "Remarks" }),
            ]),
          ]),
          el("tbody", null, s.remediation_history.map((h) => el("tr", null, [
            el("td", { className: "mono", text: fmtTimestamp(h.changed_at) }),
            el("td", { className: "mono", text: `#${h.remediation_id}` }),
            el("td", { className: "mono", text: `${h.old_status} -> ${h.new_status}` }),
            el("td", { text: h.changed_by_name || "Unrecorded" }),
            el("td", { className: "cell-wrap", text: h.remarks || "" }),
          ]))),
        ]),
      ]),
    ]));
  }
  frag.appendChild(histSection);
  return frag;
}

function renderImportsView() {
  const s = state.snapshot;
  const srcById = new Map(s.data_sources.map((d) => [d.source_id, d]));
  const latest = s.import_runs[0] || null;
  const frag = document.createDocumentFragment();

  frag.appendChild(sectionHeader(
    "ETL reconciliation",
    "Import Audit",
    null,
    []
  ));

  if (latest) {
    frag.appendChild(el("div", { className: "reconcile-eq import-run" }, [
      el("div", { className: "eq-term" }, [el("span", { className: "eq-lbl", text: `Latest run #${latest.run_id}` }), statusMark(latest.status)]),
      el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latest.retrieved_count) }), el("span", { className: "eq-lbl", text: "Retrieved" })]),
      el("span", { className: "eq-op", text: "=" }),
      el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latest.accepted_count) }), el("span", { className: "eq-lbl", text: "Accepted" })]),
      el("span", { className: "eq-op", text: "+" }),
      el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latest.rejected_count) }), el("span", { className: "eq-lbl", text: "Rejected" })]),
      el("span", { className: "eq-op", text: "|" }),
      el("div", { className: "eq-term" }, [el("span", { className: "eq-num", text: String(latest.applied_count) }), el("span", { className: "eq-lbl", text: "Applied" })]),
    ]));
  }

  const runsFrame = el("section", { className: "surface-frame" }, [
    el("div", { className: "frame-bar" }, [el("h2", { className: "frame-title", text: `Import Runs (${s.import_runs.length})` })]),
  ]);
  if (!s.import_runs.length) {
    runsFrame.appendChild(emptyBlock("No import runs recorded", "Run the Python ETL loader to populate IMPORT_RUN."));
  } else {
    runsFrame.appendChild(el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": "Import runs table" }, [
      el("table", { className: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "Run" }),
            el("th", { text: "Source" }),
            el("th", { text: "Status" }),
            el("th", { className: "num", text: "Retrieved" }),
            el("th", { className: "num", text: "Accepted" }),
            el("th", { className: "num", text: "Rejected" }),
            el("th", { className: "num", text: "Applied" }),
            el("th", { text: "Started (UTC)" }),
            el("th", { text: "Manifest" }),
          ]),
        ]),
        el("tbody", null, s.import_runs.map((r) => {
          const src = srcById.get(r.source_id);
          return el("tr", null, [
            el("td", { className: "mono", text: `#${r.run_id}` }),
            el("td", null, [el("span", { text: src ? src.source_name : `Source #${r.source_id}` }), el("span", { className: "cell-sub", text: r.dataset_version || "Unspecified" })]),
            el("td", null, [statusMark(r.status)]),
            el("td", { className: "num mono", text: String(r.retrieved_count) }),
            el("td", { className: "num mono", text: String(r.accepted_count) }),
            el("td", { className: "num mono", text: String(r.rejected_count) }),
            el("td", { className: "num mono", text: String(r.applied_count) }),
            el("td", { className: "mono", text: fmtTimestamp(r.started_at) }),
            el("td", { className: "cell-wrap mono", text: r.manifest_locator }),
          ]);
        })),
      ]),
    ]));
  }
  frag.appendChild(runsFrame);

  frag.appendChild(el("div", { className: "editorial-split" }, [
    el("section", null, [
      el("div", { className: "section-header" }, [el("h2", { className: "section-title", text: `Rejected Rows (${s.import_rejects.length})` })]),
      s.import_rejects.length
        ? el("div", { className: "ruled-list" }, s.import_rejects.map((rj) =>
            el("div", { className: "ruled-item" }, [
              el("strong", { className: "mono", text: `Run #${rj.run_id} / ${rj.external_id || rj.row_locator}` }),
              el("span", { className: "prose", text: rj.reason }),
            ])))
        : emptyBlock("Zero rejected rows", "All rows from recorded runs passed manifest and schema validation."),
    ]),
    el("section", null, [
      el("div", { className: "section-header" }, [el("h2", { className: "section-title", text: "Data Sources" })]),
      el("div", { className: "ruled-list" }, s.data_sources.map((d) =>
        el("div", { className: "ruled-item" }, [
          el("strong", { text: d.source_name }),
          el("span", { className: "cell-sub mono", text: d.source_url }),
        ]))),
    ]),
  ]));

  return frag;
}

async function executeActiveReport() {
  const spec = state.reports.find((r) => r.id === state.activeReportId);
  if (!spec || state.reportLoading) return;
  state.reportResult = null;
  state.reportLoading = true;
  state.reportError = null;
  renderCurrentView();
  document.getElementById("active-report-title")?.focus();
  announce(`Running ${spec.title}.`);

  const qs = new URLSearchParams();
  for (const key of spec.params || []) qs.set(key, state.reportParams[key] || "");
  const url = `/api/reports/${encodeURIComponent(spec.id)}${qs.toString() ? `?${qs}` : ""}`;
  try {
    state.reportResult = await fetchJson(url);
    announce(`Report returned ${state.reportResult.row_count} rows.`);
  } catch (err) {
    state.reportResult = null;
    state.reportError = /PLS-00103/i.test(err.message) && /V_SQL/i.test(err.message)
      ? "Oracle could not compile the report at V_SQL (PLS-00103). Check that this server loaded the corrected Oracle reader."
      : err.message || "Report execution failed.";
    announce(`Report error: ${state.reportError}`);
  } finally {
    state.reportLoading = false;
    if (state.route === "reports") renderCurrentView();
  }
}

function renderReportsView() {
  const frag = document.createDocumentFragment();
  frag.appendChild(sectionHeader(
    "Oracle · Read only",
    "SQL views and reports",
    null,
    []
  ));

  if (!state.reports.length) {
    frag.appendChild(el("div", { className: "surface-frame" }, [emptyBlock("No report catalog loaded", "Refresh to retrieve the server-side SQL allowlist.")]));
    return frag;
  }

  const byCat = new Map();
  for (const r of state.reports) {
    if (!byCat.has(r.category)) byCat.set(r.category, []);
    byCat.get(r.category).push(r);
  }
  const activeSpec = state.reports.find((r) => r.id === state.activeReportId) || state.reports[0];
  state.activeReportId = activeSpec.id;

  function selectReport(id) {
    state.activeReportId = id;
    state.reportResult = null;
    state.reportError = null;
    renderCurrentView();
    announce(state.reports.find((item) => item.id === id).title);
  }

  const picker = el("label", { className: "report-picker field" }, [
    `Report ${state.reports.indexOf(activeSpec) + 1} of ${state.reports.length}`,
    el("select", { id: "report-choice", className: "select", disabled: state.reportLoading,
      onChange: (event) => selectReport(event.target.value) },
      Array.from(byCat, ([category, items]) => el("optgroup", { label: category },
        items.map((item) => el("option", { value: item.id, text: item.title, selected: item.id === activeSpec.id }))))),
  ]);
  const index = state.reports.indexOf(activeSpec);
  const step = (offset, label) => el("button", {
    type: "button", className: "btn btn-secondary", id: `step-${label}`, text: label,
    disabled: state.reportLoading || !state.reports[index + offset],
    onClick: () => {
      selectReport(state.reports[index + offset].id);
      if (document.activeElement === document.body) document.getElementById("report-choice").focus();
    },
  });

  const frame = el("section", { className: "surface-frame", "aria-labelledby": "active-report-title" });
  const actions = [];
  if (state.reportResult && state.reportResult.rows && state.reportResult.rows.length) {
    actions.push(el("button", {
      type: "button", className: "btn btn-secondary btn-compact", text: "Export CSV",
      onClick: () => downloadCsv(`${activeSpec.id}.csv`, state.reportResult.columns, state.reportResult.rows),
    }));
  }
  actions.push(el("button", {
    type: "button", className: "btn btn-primary btn-compact",
    text: state.reportLoading ? "Running..." : "Run query",
    disabled: state.reportLoading,
    onClick: executeActiveReport,
  }));

  frame.appendChild(el("div", { className: "frame-bar" }, [
    el("div", null, [
      el("h2", { id: "active-report-title", tabindex: "-1", className: "frame-title", text: "Query results" }),
      el("p", { className: "frame-meta", text: `${activeSpec.description} (${activeSpec.source_ref})` }),
    ]),
  ]));

  if (activeSpec.params && activeSpec.params.length) {
    const sw = state.snapshot ? state.snapshot.software : [];
    const cves = state.snapshot ? state.snapshot.vulnerabilities : [];
    frame.appendChild(el("fieldset", { className: "report-params", disabled: state.reportLoading,
      "aria-label": "Query parameters", onChange: () => {
        if (!state.reportResult && !state.reportError) return;
        state.reportResult = null;
        state.reportError = null;
        renderCurrentView();
      } }, activeSpec.params.map((key) => {
      let ctrl;
      if (key === "cve_id") {
        ctrl = el("select", { id: `rp-${key}`, className: "select", onChange: (e) => { state.reportParams[key] = e.target.value; } },
          cves.map((v) => el("option", { value: v.cve_id, selected: state.reportParams[key] === v.cve_id, text: v.cve_id })));
      } else if (key === "cpe_part") {
        ctrl = el("select", { id: `rp-${key}`, className: "select", onChange: (e) => { state.reportParams[key] = e.target.value; } },
          ["a", "o", "h"].map((pt) => el("option", { value: pt, selected: state.reportParams[key] === pt, text: pt })));
      } else if (key === "cpe_vendor") {
        const vendors = Array.from(new Set(sw.map((x) => x.cpe_vendor))).sort();
        ctrl = el("select", { id: `rp-${key}`, className: "select", onChange: (e) => { state.reportParams[key] = e.target.value; } },
          vendors.map((vd) => el("option", { value: vd, selected: state.reportParams[key] === vd, text: vd })));
      } else if (key === "cpe_product") {
        const products = Array.from(new Set(sw.map((x) => x.cpe_product))).sort();
        ctrl = el("select", { id: `rp-${key}`, className: "select", onChange: (e) => { state.reportParams[key] = e.target.value; } },
          products.map((pr) => el("option", { value: pr, selected: state.reportParams[key] === pr, text: pr })));
      } else {
        ctrl = el("input", { id: `rp-${key}`, type: "text", className: "input", value: state.reportParams[key] || "", onInput: (e) => { state.reportParams[key] = e.target.value; } });
      }
      return el("div", { className: "field" }, [el("label", { className: "field-label", for: `rp-${key}`, text: key }), ctrl]);
    })));
  }

  if (state.reportLoading) {
    frame.appendChild(loadingBlock("Executing read-only SQL report"));
  } else if (state.reportError) {
    frame.appendChild(errorBlock(state.reportError, executeActiveReport));
  } else if (state.reportResult && state.reportResult.report.id === activeSpec.id) {
    const res = state.reportResult;
    frame.appendChild(el("div", { className: "filter-meta-row" }, [
      el("span", { text: `${res.row_count} row${res.row_count === 1 ? "" : "s"} · ${fmtTimestamp(res.executed_at)}` }),
    ]));
    if (!res.rows.length) {
      frame.appendChild(emptyBlock("Query returned zero rows", "Valid empty result for the current demo dataset (for example, zero overdue tasks or zero recent CVEs)."));
    } else {
      frame.appendChild(el("div", { className: "table-scroll", tabindex: "0", role: "region", "aria-label": `${activeSpec.title} results` }, [
        el("table", { className: "data-table" }, [
          el("thead", null, [el("tr", null, res.columns.map((c) => el("th", { className: "mono", text: c })))]),
          el("tbody", null, res.rows.map((row) =>
            el("tr", null, row.map((val) => el("td", { className: "mono cell-wrap", text: val === null || val === undefined ? "NULL" : String(val) }))))),
        ]),
      ]));
    }
  } else {
    frame.appendChild(emptyBlock("No results yet", "Select Run query to read the current rows."));
  }

  frag.appendChild(el("div", { className: "reports-workbench" }, [
    el("div", { className: "report-tools" }, [
      picker, el("div", { className: "header-actions" }, [step(-1, "Previous"), step(1, "Next"), ...actions]),
    ]),
    frame,
  ]));
  return frag;
}

function renderCurrentViewPreserveFocus(inputId, cursorPos) {
  renderCurrentView();
  const next = document.getElementById(inputId);
  if (next) {
    next.focus();
    if (typeof cursorPos === "number" && typeof next.setSelectionRange === "function") {
      next.setSelectionRange(cursorPos, cursorPos);
    }
  }
}

function renderCurrentView() {
  const focusId = dom.viewRoot.contains(document.activeElement) ? document.activeElement.id : "";
  const title = ROUTES[state.route] || ROUTES.overview;
  document.title = `${title} | CVMS Exposure Ledger`;
  for (const link of dom.navLinks) {
    const active = link.dataset.route === state.route;
    link.classList.toggle("is-active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }

  clear(dom.viewRoot);
  if (state.loading && !state.snapshot) {
    dom.viewRoot.appendChild(loadingBlock("Reading CVMS snapshot from Oracle"));
    return;
  }
  if (state.error && !state.snapshot) {
    dom.viewRoot.appendChild(errorBlock(state.error));
    return;
  }
  if (!state.snapshot) {
    dom.viewRoot.appendChild(loadingBlock("Preparing CVMS console"));
    return;
  }

  const renderers = {
    overview: renderOverviewView,
    cves: renderCvesView,
    assets: renderAssetsView,
    findings: renderFindingsView,
    remediation: renderRemediationView,
    imports: renderImportsView,
    reports: renderReportsView,
  };
  if (state.error) {
    dom.viewRoot.appendChild(errorBlock(`Showing the snapshot from ${fmtTimestamp(state.snapshot.fetched_at)}. ${state.error}`));
  }
  dom.viewRoot.appendChild((renderers[state.route] || renderOverviewView)());
  if (focusId) document.getElementById(focusId)?.focus({ preventScroll: true });
}

function syncRouteFromHash() {
  const raw = (window.location.hash || "#overview").replace(/^#/, "").trim();
  if (raw === "main-content") return;
  state.route = Object.prototype.hasOwnProperty.call(ROUTES, raw) ? raw : "overview";
  closeDrawer();
  closeMobileNav(false);
  renderCurrentView();
  document.getElementById("main-content").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function init() {
  dom.navBackdrop = document.getElementById("nav-backdrop");
  dom.mobileNavSheet = document.getElementById("mobile-nav-sheet");
  dom.mobileMenuBtn = document.getElementById("mobile-menu-btn");
  dom.mobileCloseBtn = document.getElementById("mobile-close-btn");
  dom.refreshBtn = document.getElementById("refresh-btn");
  dom.connDot = document.getElementById("conn-dot");
  dom.connLabel = document.getElementById("conn-label");
  dom.connMeta = document.getElementById("conn-meta");
  dom.syncStamp = document.getElementById("sync-stamp");
  dom.footerStamp = document.getElementById("footer-stamp");
  dom.navCountCves = document.getElementById("nav-count-cves");
  dom.navCountAssets = document.getElementById("nav-count-assets");
  dom.navCountFindings = document.getElementById("nav-count-findings");
  dom.navCountTasks = document.getElementById("nav-count-tasks");
  dom.viewRoot = document.getElementById("view-root");
  dom.liveStatus = document.getElementById("live-status");
  dom.navLinks = Array.from(document.querySelectorAll("[data-route]"));
  dom.drawerBackdrop = document.getElementById("drawer-backdrop");
  dom.detailDrawer = document.getElementById("detail-drawer");
  dom.drawerKicker = document.getElementById("drawer-kicker");
  dom.drawerTitle = document.getElementById("drawer-title");
  dom.drawerBody = document.getElementById("drawer-body");
  dom.drawerCloseBtn = document.getElementById("drawer-close-btn");

  dom.mobileMenuBtn.addEventListener("click", (e) => openMobileNav(e.currentTarget));
  dom.mobileCloseBtn.addEventListener("click", () => closeMobileNav(true));
  dom.navBackdrop.addEventListener("click", () => closeMobileNav(true));
  dom.refreshBtn.addEventListener("click", loadAllData);
  dom.drawerCloseBtn.addEventListener("click", closeDrawer);
  dom.drawerBackdrop.addEventListener("click", closeDrawer);

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (!dom.detailDrawer.hidden) closeDrawer();
      else if (!dom.mobileNavSheet.hidden) closeMobileNav(true);
    }
  });

  document.querySelector(".skip-link").addEventListener("click", (event) => {
    event.preventDefault();
    document.getElementById("main-content").focus();
  });
  dom.mobileNavSheet.addEventListener("click", (event) => {
    if (event.target.closest("a")) closeMobileNav(true);
  });
  window.matchMedia("(min-width: 74rem)").addEventListener("change", (event) => {
    if (event.matches && !dom.mobileNavSheet.hidden) {
      closeMobileNav(false);
      document.querySelector(".primary-nav .is-active")?.focus();
    }
  });
  window.addEventListener("hashchange", syncRouteFromHash);
  syncRouteFromHash();
  loadAllData();
}

document.addEventListener("DOMContentLoaded", init);
