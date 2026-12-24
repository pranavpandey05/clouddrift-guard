(() => {
  const SEVERITY_WEIGHTS = {
    critical: 25,
    high: 15,
    medium: 8,
    low: 3,
    info: 0,
  };

  const MAX_PLAYBOOK_DEFAULT = 3;
  const EVIDENCE_MAX_CHARS = 140;

  const state = {
    currentScan: null,
    history: [],
    selectedForCompare: new Set(),
    findingFilter: "all",
    showErrors: false,
    showAllPlaybook: false,
  };

  const els = {
    statusLine: document.getElementById("statusLine"),
    activeScanId: document.getElementById("activeScanId"),
    downloadReportBtn: document.getElementById("downloadReportBtn"),
    webappUrl: document.getElementById("webappUrl"),
    bucketName: document.getElementById("bucketName"),
    roleName: document.getElementById("roleName"),
    demoModeLabel: document.getElementById("demoModeLabel"),
    demoModeToggle: document.getElementById("demoModeToggle"),
    runScanBtn: document.getElementById("runScanBtn"),
    remediateBtn: document.getElementById("remediateBtn"),
    moreBtn: document.getElementById("moreBtn"),
    morePopover: document.getElementById("morePopover"),
    compareLatestBtn: document.getElementById("compareLatestBtn"),
    dryRunToggle: document.getElementById("dryRunToggle"),
    refreshHistoryBtn: document.getElementById("refreshHistoryBtn"),
    errorsToggleBtn: document.getElementById("errorsToggleBtn"),
    remediateOutput: document.getElementById("remediateOutput"),
    kpiScore: document.getElementById("kpiScore"),
    kpiSeverity: document.getElementById("kpiSeverity"),
    kpiDelta: document.getElementById("kpiDelta"),
    kpiChains: document.getElementById("kpiChains"),
    execScanId: document.getElementById("execScanId"),
    execTarget: document.getElementById("execTarget"),
    execTime: document.getElementById("execTime"),
    chainsContainer: document.getElementById("chainsContainer"),
    findingsContainer: document.getElementById("findingsContainer"),
    playbookContainer: document.getElementById("playbookContainer"),
    playbookToggleBtn: document.getElementById("playbookToggleBtn"),
    verificationStatus: document.getElementById("verificationStatus"),
    deltaIds: document.getElementById("deltaIds"),
    deltaSummary: document.getElementById("deltaSummary"),
    deltaDetails: document.getElementById("deltaDetails"),
    historyBody: document.getElementById("historyBody"),
    compareSelectedBtn: document.getElementById("compareSelectedBtn"),
  };

  function setStatus(msg) {
    els.statusLine.textContent = msg;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function severityBadge(sev) {
    const normalized = String(sev || "info").toLowerCase();
    return makeEl("span", `badge sev-${normalized}`, normalized);
  }

  function isErrorFinding(finding) {
    const cat = String(finding.category || "").toLowerCase();
    const title = String(finding.title || "").toLowerCase();
    const ev = String(finding.evidence || "").toLowerCase();
    return (
      cat === "cloud_scan_error" ||
      cat === "web_scan_error" ||
      cat.endsWith("_error") ||
      ev.includes("connection refused") ||
      title.includes("unreachable")
    );
  }

  function sanitizeEvidenceForUi(raw) {
    if (!raw) return "";
    return String(raw)
      .replace(
        /\b(aws_secret_access_key|aws_access_key_id|secret_key|api_key|token|password|passwd)\s*([=:])\s*([^\s,;]+)/gi,
        "$1$2[MASKED]"
      )
      .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[MASKED_AWS_KEY]")
      .trim();
  }

  function buildTruncatedEvidence(rawText) {
    const clean = sanitizeEvidenceForUi(rawText);
    if (!clean) return null;

    const lines = clean.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const previewLines = lines.slice(0, 2).join("\n");
    const isLong = lines.length > 2 || previewLines.length > EVIDENCE_MAX_CHARS;
    const shortText = isLong
      ? `${previewLines.slice(0, EVIDENCE_MAX_CHARS).trimEnd()}…`
      : previewLines;

    const wrapper = makeEl("div");
    const box = makeEl("div", "mono-box", shortText);
    wrapper.appendChild(box);

    if (isLong) {
      let expanded = false;
      const toggleBtn = makeEl("button", "sm", "Details");
      toggleBtn.style.marginTop = "8px";
      toggleBtn.addEventListener("click", () => {
        expanded = !expanded;
        box.textContent = expanded ? clean : shortText;
        toggleBtn.textContent = expanded ? "Hide details" : "Details";
      });
      wrapper.appendChild(toggleBtn);
    }
    return wrapper;
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body.detail) detail = body.detail;
      } catch (_) {}
      throw new Error(detail);
    }
    return res.json();
  }

  function deduplicateFindings(findings) {
    const seen = new Set();
    const out = [];
    for (const f of findings) {
      const key = `${f.source}::${f.category}::${f.title}::${f.resource}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(f);
    }
    return out;
  }

  function buildPlaybook(findings, attackChains) {
    const chainMap = {};
    const chainBoosts = {};
    for (const c of attackChains || []) {
      chainBoosts[c.id] = (c.base_score_boost || 0) * (c.confidence || 0);
      for (const fid of c.related_finding_ids || []) {
        if (!chainMap[fid]) chainMap[fid] = [];
        chainMap[fid].push(c.id);
      }
    }

    const dedupMap = new Map();
    for (const f of findings || []) {
      if (f.severity === "info" || isErrorFinding(f)) continue;
      const chains = Array.from(new Set(chainMap[f.id] || []));
      const baseWeight = SEVERITY_WEIGHTS[f.severity] || 0;
      const chainWeight = chains.reduce((acc, cid) => acc + (chainBoosts[cid] || 0), 0);
      const impact = baseWeight + chainWeight;
      const dedupKey = `${String(f.title || "").trim().toLowerCase()}::${String(f.remediation || "").trim().toLowerCase()}`;

      const existing = dedupMap.get(dedupKey);
      if (!existing) {
        dedupMap.set(dedupKey, {
          finding_id: f.id,
          title: f.title,
          severity: f.severity,
          remediation: f.remediation,
          breaks_chains: chains,
          impact,
        });
      } else {
        existing.breaks_chains = Array.from(
          new Set(existing.breaks_chains.concat(chains))
        );
        if (impact > existing.impact) {
          existing.impact = impact;
          existing.severity = f.severity;
        }
      }
    }

    const items = Array.from(dedupMap.values()).map((item) => ({
      ...item,
      breaks_chains: item.breaks_chains.sort(),
    }));
    items.sort((a, b) => b.impact - a.impact || a.finding_id.localeCompare(b.finding_id));
    return items.map((item, idx) => ({ ...item, priority: idx + 1 }));
  }

  function renderDeltaBadge(delta) {
    if (delta < 0) {
      els.kpiDelta.className = "badge delta-down";
      els.kpiDelta.textContent = `${delta.toFixed(1)}`;
    } else if (delta > 0) {
      els.kpiDelta.className = "badge delta-up";
      els.kpiDelta.textContent = `+${delta.toFixed(1)}`;
    } else {
      els.kpiDelta.className = "badge delta-flat";
      els.kpiDelta.textContent = "0.0";
    }
  }

  function renderExecutiveSummary(scan) {
    if (!scan) return;
    const chains = scan.attack_chains || [];

    els.kpiScore.textContent = Number(scan.risk_score).toFixed(1);
    els.kpiSeverity.className = `badge sev-${scan.severity}`;
    els.kpiSeverity.textContent = scan.severity;
    els.kpiChains.textContent = String(chains.length);
    els.activeScanId.textContent = scan.scan_id;
    els.downloadReportBtn.disabled = false;

    els.execScanId.textContent = scan.scan_id;
    els.execTarget.textContent = `${scan.webapp_url} | ${scan.bucket_name}`;
    els.execTime.textContent = new Date(scan.created_at).toISOString();

    const idx = state.history.findIndex((h) => h.scan_id === scan.scan_id);
    if (idx !== -1 && idx + 1 < state.history.length) {
      const prev = state.history[idx + 1];
      const delta = Number((scan.risk_score - prev.risk_score).toFixed(2));
      renderDeltaBadge(delta);
    } else {
      els.kpiDelta.className = "badge delta-flat";
      els.kpiDelta.textContent = "--";
    }
  }

  function chainHopsFor(chain) {
    if (chain.id === "chain-web-config-to-public-s3") {
      return ["Web Endpoint", "Public S3 Bucket"];
    }
    if (chain.id === "chain-web-exposure-to-iam-escalation") {
      return ["Web Exposure", "Wildcard IAM Role"];
    }
    return ["Web Surface", "Cloud Resource"];
  }

  function renderChains(scan) {
    clearEl(els.chainsContainer);
    const chains = (scan && scan.attack_chains) || [];
    if (!chains.length) {
      els.chainsContainer.className = "empty";
      els.chainsContainer.textContent = "None detected.";
      return;
    }
    els.chainsContainer.className = "";

    const findingById = new Map((scan.findings || []).map((f) => [f.id, f]));

    for (const chain of chains) {
      const card = makeEl("div", "item-card");
      const top = makeEl("div", "card-top");
      top.appendChild(makeEl("div", "card-title", chain.title));

      const meta = makeEl("div", "meta-row");
      meta.appendChild(severityBadge(chain.severity));
      meta.appendChild(
        makeEl("span", "badge delta-flat", `${Math.round((chain.confidence || 0) * 100)}%`)
      );
      top.appendChild(meta);
      card.appendChild(top);

      const flow = makeEl("div", "hop-flow");
      const [sourceHop, targetHop] = chainHopsFor(chain);
      flow.appendChild(makeEl("span", "hop-node", sourceHop));
      flow.appendChild(makeEl("span", "hop-arrow", "→"));
      flow.appendChild(makeEl("span", "hop-node", targetHop));
      card.appendChild(flow);

      card.appendChild(makeEl("div", "status-line", chain.description));

      const remediations = (chain.related_finding_ids || [])
        .map((fid) => findingById.get(fid))
        .filter(Boolean)
        .map((f) => f.remediation);
      if (remediations.length) {
        card.appendChild(makeEl("div", "mono-box", `Fix: ${remediations[0]}`));
      }

      els.chainsContainer.appendChild(card);
    }
  }

  function renderFindings(scan) {
    clearEl(els.findingsContainer);
    const rawAll = (scan && scan.findings) || [];
    const all = deduplicateFindings(rawAll);
    const bySource =
      state.findingFilter === "all"
        ? all
        : all.filter((f) => f.source === state.findingFilter);

    const errorItems = bySource.filter(isErrorFinding);
    const regularItems = bySource.filter((f) => !isErrorFinding(f));

    if (errorItems.length > 0) {
      els.errorsToggleBtn.classList.remove("hidden");
      els.errorsToggleBtn.textContent = state.showErrors
        ? `Hide Errors (${errorItems.length})`
        : `Show Errors (${errorItems.length})`;
    } else {
      els.errorsToggleBtn.classList.add("hidden");
      state.showErrors = false;
    }

    const visible = state.showErrors ? regularItems.concat(errorItems) : regularItems;
    if (!visible.length) {
      els.findingsContainer.className = "empty";
      els.findingsContainer.textContent = errorItems.length
        ? `No active findings (${errorItems.length} probe errors hidden in More).`
        : "No findings match the current filter.";
      return;
    }
    els.findingsContainer.className = "";

    for (const f of visible) {
      const card = makeEl("div", "item-card");
      const top = makeEl("div", "card-top");
      top.appendChild(makeEl("div", "card-title", f.title));

      const meta = makeEl("div", "meta-row");
      meta.appendChild(makeEl("span", "badge delta-flat", f.source));
      meta.appendChild(severityBadge(f.severity));
      top.appendChild(meta);
      card.appendChild(top);

      card.appendChild(makeEl("div", "status-line", `${f.category} • ${f.resource}`));
      const evidenceEl = buildTruncatedEvidence(f.evidence);
      if (evidenceEl) {
        card.appendChild(evidenceEl);
      }
      els.findingsContainer.appendChild(card);
    }
  }

  function renderPlaybook(scan) {
    clearEl(els.playbookContainer);
    const items = scan ? buildPlaybook(scan.findings, scan.attack_chains) : [];
    if (!items.length) {
      els.playbookToggleBtn.classList.add("hidden");
      els.playbookContainer.className = "empty";
      els.playbookContainer.textContent = "No remediation actions required.";
      return;
    }
    els.playbookContainer.className = "";

    if (items.length > MAX_PLAYBOOK_DEFAULT) {
      els.playbookToggleBtn.classList.remove("hidden");
      els.playbookToggleBtn.textContent = state.showAllPlaybook
        ? "Show top 3"
        : `Show all (${items.length})`;
    } else {
      els.playbookToggleBtn.classList.add("hidden");
      state.showAllPlaybook = false;
    }

    const visibleItems = state.showAllPlaybook
      ? items
      : items.slice(0, MAX_PLAYBOOK_DEFAULT);

    for (const item of visibleItems) {
      const row = makeEl("div", "item-card");
      const top = makeEl("div", "card-top");
      top.appendChild(makeEl("div", "card-title", `#${item.priority} ${item.title}`));

      const right = makeEl("div", "meta-row");
      right.appendChild(severityBadge(item.severity));
      const copyBtn = makeEl("button", "sm", "Copy");
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(item.remediation);
          copyBtn.textContent = "Copied";
          setTimeout(() => {
            copyBtn.textContent = "Copy";
          }, 1200);
        } catch (_) {
          copyBtn.textContent = "Failed";
        }
      });
      right.appendChild(copyBtn);
      top.appendChild(right);
      row.appendChild(top);

      if (item.breaks_chains.length) {
        row.appendChild(
          makeEl("div", "status-line", `Breaks: ${item.breaks_chains.join(", ")}`)
        );
      }
      row.appendChild(makeEl("div", "mono-box", item.remediation));
      els.playbookContainer.appendChild(row);
    }
  }

  function renderScan(scan) {
    state.currentScan = scan;
    state.showErrors = false;
    state.showAllPlaybook = false;
    renderExecutiveSummary(scan);
    renderChains(scan);
    renderFindings(scan);
    renderPlaybook(scan);
    renderHistory();
  }

  function renderHistory() {
    clearEl(els.historyBody);
    const rows = state.history || [];
    if (!rows.length) {
      const tr = document.createElement("tr");
      const td = makeEl("td", "empty", "No scans recorded yet.");
      td.colSpan = 8;
      tr.appendChild(td);
      els.historyBody.appendChild(tr);
      updateCompareButton();
      return;
    }

    for (const item of rows) {
      const tr = document.createElement("tr");
      tr.className = "history-row";
      if (state.currentScan && state.currentScan.scan_id === item.scan_id) {
        tr.classList.add("active");
      }

      const chkTd = document.createElement("td");
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = state.selectedForCompare.has(item.scan_id);
      chk.addEventListener("click", (e) => e.stopPropagation());
      chk.addEventListener("change", () => {
        if (chk.checked) {
          if (state.selectedForCompare.size >= 2) {
            const oldest = state.selectedForCompare.values().next().value;
            state.selectedForCompare.delete(oldest);
          }
          state.selectedForCompare.add(item.scan_id);
        } else {
          state.selectedForCompare.delete(item.scan_id);
        }
        renderHistory();
      });
      chkTd.appendChild(chk);
      tr.appendChild(chkTd);

      tr.appendChild(makeEl("td", null, item.scan_id));
      tr.appendChild(makeEl("td", null, new Date(item.created_at).toISOString()));
      tr.appendChild(makeEl("td", null, `${item.webapp_url} | ${item.bucket_name}`));
      tr.appendChild(makeEl("td", null, Number(item.risk_score).toFixed(1)));

      const sevTd = document.createElement("td");
      sevTd.appendChild(severityBadge(item.severity));
      tr.appendChild(sevTd);

      tr.appendChild(makeEl("td", null, String(item.finding_count)));
      tr.appendChild(makeEl("td", null, String(item.attack_chain_count)));

      tr.addEventListener("click", () => loadScan(item.scan_id));
      els.historyBody.appendChild(tr);
    }
    updateCompareButton();
  }

  function updateCompareButton() {
    const count = state.selectedForCompare.size;
    els.compareSelectedBtn.textContent = `Compare Selected (${count}/2)`;
    els.compareSelectedBtn.disabled = count !== 2;
  }

  function renderDelta(delta) {
    els.deltaIds.classList.remove("hidden");
    els.deltaDetails.classList.remove("hidden");
    els.deltaIds.textContent = `${delta.baseline_scan_id} → ${delta.target_scan_id}`;
    els.deltaSummary.textContent = delta.summary;
    renderDeltaBadge(delta.risk_score_delta);

    if (delta.risk_score_delta < 0) {
      els.verificationStatus.className = "badge delta-down";
      els.verificationStatus.textContent = "Verified Improved";
    } else if (delta.risk_score_delta > 0) {
      els.verificationStatus.className = "badge delta-up";
      els.verificationStatus.textContent = "Regression";
    } else {
      els.verificationStatus.className = "badge delta-flat";
      els.verificationStatus.textContent = "No Change";
    }

    const resolvedNames = (delta.resolved_findings || []).map((f) => f.id);
    const newNames = (delta.new_findings || []).map((f) => f.id);
    const brokenChains = (delta.resolved_attack_chains || []).map((c) => c.id);
    const lines = [
      `Baseline: ${delta.baseline_risk_score.toFixed(2)} | Target: ${delta.target_risk_score.toFixed(2)} | Delta: ${delta.risk_score_delta >= 0 ? "+" : ""}${delta.risk_score_delta.toFixed(2)}`,
      `Resolved Findings (${resolvedNames.length}): ${resolvedNames.join(", ") || "none"}`,
      `New Findings (${newNames.length}): ${newNames.join(", ") || "none"}`,
      `Broken Chains (${brokenChains.length}): ${brokenChains.join(", ") || "none"}`,
    ];
    els.deltaDetails.textContent = lines.join("\n");
  }

  function syncDemoToggleStyle() {
    if (!els.demoModeLabel || !els.demoModeToggle) return;
    els.demoModeLabel.classList.toggle("is-checked", els.demoModeToggle.checked);
  }

  async function refreshHistory() {
    try {
      state.history = await apiJson("/api/scans");
      renderHistory();
      setStatus("Ready");
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function loadScan(scanId) {
    setStatus(`Loading ${scanId}...`);
    try {
      const scan = await apiJson(`/api/scans/${encodeURIComponent(scanId)}`);
      renderScan(scan);
      setStatus(`Loaded ${scan.scan_id}`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function runScan() {
    els.runScanBtn.disabled = true;
    setStatus("Running scan...");
    try {
      const payload = {
        webapp_url: els.webappUrl.value.trim(),
        bucket_name: els.bucketName.value.trim(),
        role_name: els.roleName.value.trim(),
        demo_mode: Boolean(els.demoModeToggle && els.demoModeToggle.checked),
      };
      const scan = await apiJson("/api/scan", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      await refreshHistory();
      renderScan(scan);
      if (state.history.length >= 2) {
        await compareScans(state.history[1].scan_id, state.history[0].scan_id);
      }
      setStatus("Scan complete");
    } catch (err) {
      setStatus(`Scan failed: ${err.message}`);
    } finally {
      els.runScanBtn.disabled = false;
    }
  }

  async function remediateLab() {
    els.remediateBtn.disabled = true;
    const dryRun = Boolean(els.dryRunToggle && els.dryRunToggle.checked);
    setStatus(dryRun ? "Running dry-run..." : "Remediating...");
    try {
      const payload = {
        bucket_name: els.bucketName.value.trim(),
        role_name: els.roleName.value.trim(),
        dry_run: dryRun,
        demo_mode: Boolean(els.demoModeToggle && els.demoModeToggle.checked),
      };
      const res = await apiJson("/api/remediate", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const lines = res.planned_actions || res.actions_taken || [];
      els.remediateOutput.textContent = `${dryRun ? "[DRY RUN] " : ""}${lines.join("\n")}`;
      els.remediateOutput.classList.remove("hidden");
      setStatus(dryRun ? "Dry run complete" : "Remediation applied");
    } catch (err) {
      setStatus(`Remediation failed: ${err.message}`);
    } finally {
      els.remediateBtn.disabled = false;
    }
  }

  async function compareScans(baseId, targetId) {
    setStatus("Comparing scans...");
    try {
      const delta = await apiJson(
        `/api/scans/compare?base_id=${encodeURIComponent(baseId)}&target_id=${encodeURIComponent(targetId)}`
      );
      renderDelta(delta);
      setStatus("Comparison ready");
    } catch (err) {
      setStatus(`Compare failed: ${err.message}`);
    }
  }

  function closeMorePopover() {
    els.morePopover.classList.add("hidden");
    els.moreBtn.setAttribute("aria-expanded", "false");
  }

  els.runScanBtn.addEventListener("click", runScan);
  els.remediateBtn.addEventListener("click", remediateLab);
  els.demoModeToggle.addEventListener("change", syncDemoToggleStyle);

  els.moreBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isHidden = els.morePopover.classList.toggle("hidden");
    els.moreBtn.setAttribute("aria-expanded", String(!isHidden));
  });

  document.addEventListener("click", (e) => {
    if (!els.morePopover.contains(e.target) && e.target !== els.moreBtn) {
      closeMorePopover();
    }
  });

  els.compareLatestBtn.addEventListener("click", () => {
    closeMorePopover();
    if (state.history.length < 2) {
      setStatus("Need at least two scans to compare");
      return;
    }
    compareScans(state.history[1].scan_id, state.history[0].scan_id);
  });

  els.refreshHistoryBtn.addEventListener("click", () => {
    closeMorePopover();
    refreshHistory();
  });

  els.errorsToggleBtn.addEventListener("click", () => {
    closeMorePopover();
    state.showErrors = !state.showErrors;
    renderFindings(state.currentScan);
  });

  els.compareSelectedBtn.addEventListener("click", () => {
    const ids = Array.from(state.selectedForCompare);
    if (ids.length !== 2) return;
    const idxA = state.history.findIndex((h) => h.scan_id === ids[0]);
    const idxB = state.history.findIndex((h) => h.scan_id === ids[1]);
    const [baseId, targetId] = idxA > idxB ? [ids[0], ids[1]] : [ids[1], ids[0]];
    compareScans(baseId, targetId);
  });

  els.downloadReportBtn.addEventListener("click", () => {
    if (!state.currentScan) return;
    window.location.href = `/api/scans/${encodeURIComponent(state.currentScan.scan_id)}/report.md`;
  });

  els.playbookToggleBtn.addEventListener("click", () => {
    state.showAllPlaybook = !state.showAllPlaybook;
    renderPlaybook(state.currentScan);
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.findingFilter = btn.dataset.filter || "all";
      renderFindings(state.currentScan);
    });
  });

  const isLocalhost = ["localhost", "127.0.0.1", ""].includes(window.location.hostname);
  if (!isLocalhost && els.demoModeToggle) {
    els.demoModeToggle.checked = true;
  }
  syncDemoToggleStyle();

  refreshHistory();
})();
