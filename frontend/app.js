(() => {
  const SEVERITY_WEIGHTS = {
    critical: 25,
    high: 15,
    medium: 8,
    low: 3,
    info: 0,
  };

  const state = {
    currentScan: null,
    history: [],
    selectedForCompare: new Set(),
    findingFilter: "all",
  };

  const els = {
    statusLine: document.getElementById("statusLine"),
    webappUrl: document.getElementById("webappUrl"),
    bucketName: document.getElementById("bucketName"),
    roleName: document.getElementById("roleName"),
    runScanBtn: document.getElementById("runScanBtn"),
    remediateBtn: document.getElementById("remediateBtn"),
    dryRunToggle: document.getElementById("dryRunToggle"),
    demoModeToggle: document.getElementById("demoModeToggle"),
    compareLatestBtn: document.getElementById("compareLatestBtn"),
    downloadReportBtn: document.getElementById("downloadReportBtn"),
    refreshHistoryBtn: document.getElementById("refreshHistoryBtn"),
    remediateOutput: document.getElementById("remediateOutput"),
    kpiScore: document.getElementById("kpiScore"),
    kpiSeverity: document.getElementById("kpiSeverity"),
    kpiDelta: document.getElementById("kpiDelta"),
    kpiFindings: document.getElementById("kpiFindings"),
    kpiChains: document.getElementById("kpiChains"),
    deltaPanel: document.getElementById("deltaPanel"),
    deltaIds: document.getElementById("deltaIds"),
    deltaSummary: document.getElementById("deltaSummary"),
    deltaDetails: document.getElementById("deltaDetails"),
    activeScanId: document.getElementById("activeScanId"),
    chainsContainer: document.getElementById("chainsContainer"),
    findingsContainer: document.getElementById("findingsContainer"),
    playbookContainer: document.getElementById("playbookContainer"),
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

    const items = [];
    for (const f of findings || []) {
      if (f.severity === "info") continue;
      const chains = Array.from(new Set(chainMap[f.id] || [])).sort();
      const baseWeight = SEVERITY_WEIGHTS[f.severity] || 0;
      const chainWeight = chains.reduce((acc, cid) => acc + (chainBoosts[cid] || 0), 0);
      items.push({
        finding_id: f.id,
        title: f.title,
        severity: f.severity,
        resource: f.resource,
        remediation: f.remediation,
        breaks_chains: chains,
        impact: baseWeight + chainWeight,
      });
    }

    items.sort((a, b) => b.impact - a.impact || a.finding_id.localeCompare(b.finding_id));
    return items.map((item, idx) => ({ ...item, priority: idx + 1 }));
  }

  function renderKpis(scan) {
    if (!scan) return;
    const findings = scan.findings || [];
    const cloudCount = findings.filter((f) => f.source === "cloud").length;
    const webCount = findings.filter((f) => f.source === "web").length;
    const chains = scan.attack_chains || [];

    els.kpiScore.textContent = Number(scan.risk_score).toFixed(1);
    els.kpiSeverity.className = `badge sev-${scan.severity}`;
    els.kpiSeverity.textContent = scan.severity;
    els.kpiFindings.textContent = `${cloudCount} / ${webCount}`;
    els.kpiChains.textContent = String(chains.length);
    els.activeScanId.textContent = `${scan.scan_id} • ${new Date(scan.created_at).toISOString()}`;
    els.downloadReportBtn.disabled = false;

    // Score delta vs previous scan in history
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

  function chainHopsFor(chain) {
    if (chain.id === "chain-web-config-to-public-s3") {
      return ["Web Endpoint", "Config/Bucket Leak", "Public S3 Bucket"];
    }
    if (chain.id === "chain-web-exposure-to-iam-escalation") {
      return ["Web Exposure", "Env/CORS Context", "Wildcard IAM Role"];
    }
    return ["Web Surface", "Correlation", "Cloud Resource"];
  }

  function renderChains(scan) {
    clearEl(els.chainsContainer);
    const chains = (scan && scan.attack_chains) || [];
    if (!chains.length) {
      els.chainsContainer.className = "empty";
      els.chainsContainer.textContent = "No multi-step attack chains detected.";
      return;
    }
    els.chainsContainer.className = "";

    const findingById = new Map((scan.findings || []).map((f) => [f.id, f]));

    for (const chain of chains) {
      const card = makeEl("div", "chain-card");
      const top = makeEl("div", "card-top");
      top.appendChild(makeEl("div", "card-title", chain.title));

      const meta = makeEl("div", "meta-row");
      meta.appendChild(severityBadge(chain.severity));
      meta.appendChild(
        makeEl("span", "badge delta-flat", `conf ${Math.round((chain.confidence || 0) * 100)}%`)
      );
      top.appendChild(meta);
      card.appendChild(top);

      // Multi-hop flow
      const flow = makeEl("div", "hop-flow");
      const hops = chainHopsFor(chain);
      hops.forEach((hop, i) => {
        flow.appendChild(makeEl("span", "hop-node", hop));
        if (i < hops.length - 1) flow.appendChild(makeEl("span", "hop-arrow", "->"));
      });
      card.appendChild(flow);

      card.appendChild(makeEl("div", null, chain.description));

      if (chain.steps && chain.steps.length) {
        const ol = makeEl("ol", "steps-list");
        for (const step of chain.steps) {
          ol.appendChild(makeEl("li", null, step));
        }
        card.appendChild(ol);
      }

      const remediations = (chain.related_finding_ids || [])
        .map((fid) => findingById.get(fid))
        .filter(Boolean)
        .map((f) => f.remediation);
      if (remediations.length) {
        const remBox = makeEl(
          "div",
          "mono-box",
          `Break chain: ${remediations[0]}`
        );
        card.appendChild(remBox);
      }

      els.chainsContainer.appendChild(card);
    }
  }

  function renderFindings(scan) {
    clearEl(els.findingsContainer);
    const all = (scan && scan.findings) || [];
    const filtered =
      state.findingFilter === "all"
        ? all
        : all.filter((f) => f.source === state.findingFilter);

    if (!filtered.length) {
      els.findingsContainer.className = "empty";
      els.findingsContainer.textContent = "No findings match the current filter.";
      return;
    }
    els.findingsContainer.className = "";

    for (const f of filtered) {
      const card = makeEl("div", "finding-card");
      const top = makeEl("div", "card-top");
      top.appendChild(makeEl("div", "card-title", f.title));

      const meta = makeEl("div", "meta-row");
      meta.appendChild(makeEl("span", "badge delta-flat", f.source));
      meta.appendChild(severityBadge(f.severity));
      top.appendChild(meta);
      card.appendChild(top);

      card.appendChild(
        makeEl("div", "status-line", `${f.category} • ${f.resource}`)
      );
      if (f.evidence) {
        card.appendChild(makeEl("div", "mono-box", f.evidence));
      }
      els.findingsContainer.appendChild(card);
    }
  }

  function renderPlaybook(scan) {
    clearEl(els.playbookContainer);
    const items = scan ? buildPlaybook(scan.findings, scan.attack_chains) : [];
    if (!items.length) {
      els.playbookContainer.className = "empty";
      els.playbookContainer.textContent = "No remediation actions required.";
      return;
    }
    els.playbookContainer.className = "";

    for (const item of items) {
      const row = makeEl("div", "playbook-item");
      const top = makeEl("div", "card-top");
      top.appendChild(
        makeEl("div", "card-title", `#${item.priority} ${item.title}`)
      );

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
    renderKpis(scan);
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
    els.deltaPanel.classList.remove("hidden");
    els.deltaIds.textContent = `${delta.baseline_scan_id} -> ${delta.target_scan_id}`;
    els.deltaSummary.textContent = delta.summary;
    renderDeltaBadge(delta.risk_score_delta);

    const resolvedNames = (delta.resolved_findings || []).map((f) => f.id);
    const newNames = (delta.new_findings || []).map((f) => f.id);
    const brokenChains = (delta.resolved_attack_chains || []).map((c) => c.id);
    const lines = [
      `Baseline Score: ${delta.baseline_risk_score.toFixed(2)} | Target Score: ${delta.target_risk_score.toFixed(2)} | Delta: ${delta.risk_score_delta >= 0 ? "+" : ""}${delta.risk_score_delta.toFixed(2)}`,
      `Resolved Findings (${resolvedNames.length}): ${resolvedNames.join(", ") || "none"}`,
      `New Findings (${newNames.length}): ${newNames.join(", ") || "none"}`,
      `Broken Attack Chains (${brokenChains.length}): ${brokenChains.join(", ") || "none"}`,
    ];
    els.deltaDetails.textContent = lines.join("\n");
  }

  async function refreshHistory(loadLatestIfEmpty = false) {
    setStatus("Refreshing history...");
    try {
      state.history = await apiJson("/api/scans");
      renderHistory();
      if (loadLatestIfEmpty && !state.currentScan && state.history.length > 0) {
        await loadScan(state.history[0].scan_id);
      } else {
        setStatus("Ready");
      }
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
    setStatus("Running cloud + web scan...");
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
      await refreshHistory(false);
      renderScan(scan);
      setStatus(`Scan complete: ${scan.scan_id}`);
    } catch (err) {
      setStatus(`Scan failed: ${err.message}`);
    } finally {
      els.runScanBtn.disabled = false;
    }
  }

  async function remediateLab() {
    els.remediateBtn.disabled = true;
    const dryRun = els.dryRunToggle.checked;
    setStatus(dryRun ? "Running remediation dry-run..." : "Remediating cloud lab...");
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
    setStatus(`Comparing ${baseId} -> ${targetId}...`);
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

  els.runScanBtn.addEventListener("click", runScan);
  els.remediateBtn.addEventListener("click", remediateLab);
  els.refreshHistoryBtn.addEventListener("click", () => refreshHistory(false));

  els.compareLatestBtn.addEventListener("click", () => {
    if (state.history.length < 2) {
      setStatus("Need at least two scans to compare");
      return;
    }
    compareScans(state.history[1].scan_id, state.history[0].scan_id);
  });

  els.compareSelectedBtn.addEventListener("click", () => {
    const ids = Array.from(state.selectedForCompare);
    if (ids.length !== 2) return;
    // Order older -> newer based on history order (newest first)
    const idxA = state.history.findIndex((h) => h.scan_id === ids[0]);
    const idxB = state.history.findIndex((h) => h.scan_id === ids[1]);
    const [baseId, targetId] = idxA > idxB ? [ids[0], ids[1]] : [ids[1], ids[0]];
    compareScans(baseId, targetId);
  });

  els.downloadReportBtn.addEventListener("click", () => {
    if (!state.currentScan) return;
    window.location.href = `/api/scans/${encodeURIComponent(state.currentScan.scan_id)}/report.md`;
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

  refreshHistory(true);
})();
