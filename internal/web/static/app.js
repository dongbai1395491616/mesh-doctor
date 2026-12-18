const state = {
  lang: localStorage.getItem("mdoc_lang") || "zh",
  theme: localStorage.getItem("mdoc_theme") || "light",
  filter: "all",
  activeFixIdx: 0,
  activeDerpTab: "compose",
  report: null,
  derpPlan: null,
};

const I18N = {
  zh: {
    nav_topology: "拓扑体检", nav_matrix: "节点矩阵", nav_conflicts: "代理冲突", nav_derp: "私有 DERP",
    btn_refresh: "刷新探测", btn_copy: "复制代码", kpi_health: "综合健康分", kpi_direct: "直连率 (Direct)",
    kpi_latency: "延迟 P50 / P95", kpi_conflicts: "代理与路由冲突",
    sec_topology: "全链路组网拓扑（点击节点查看离线定性）",
    sec_topology_sub: "绿实线为 UDP 直连，琥珀虚线为 DERP 中继，红虚线为代理劫持或离线节点",
    leg_direct: "直连", leg_derp: "DERP 中继", leg_err: "离线/劫持",
    inspector_hint: "点击上方任意节点查看控制面、ARP、SSH Banner 与根因定性详情。",
    sec_derp_ladder: "DERP 中继延迟天梯 & NAT 穿透",
    sec_derp_ladder_sub: "优先选择低延迟近源私有 DERP（Region 900+）",
    sec_matrix: "Direct vs DERP 矩阵 & 离线精准定性",
    sec_matrix_sub: "融合 Tailscale / WireGuard 控制面、局域网 ARP 探针与 SSH 握手特征",
    flt_all: "全部", flt_direct: "直连", flt_derp: "DERP 中继", flt_attn: "异常 / 离线",
    th_node: "节点", th_ip: "组网 / 内网 IP", th_path: "链路路径", th_rtt: "延迟热力条", th_diagnosis: "精准定性与修复建议",
    sec_conflicts: "WSL2 / 本地代理防打架诊断",
    sec_conflicts_sub: "检测 Fake-IP (198.18/15)、TUN 抢占 100.64/10、MagicDNS 与 MTU 黑洞",
    sec_fixes: "一键复制修复方案", sec_fixes_sub: "Mihomo / Clash Meta · sing-box · WSL2 · MTU 钳制",
    sec_derp_builder: "私有鉴权 DERP 容器编排 & 实时验通",
    sec_derp_builder_sub: "生成防白嫖 --verify-clients 的 docker-compose.yml + Tailscale ACL，并执行 HTTPS + RFC 5389 UDP STUN 探测",
    lbl_host: "公网 IP 或域名", lbl_verify_clients: "启用 --verify-clients 客户端鉴权（仅允许本 Tailnet 节点使用，防白嫖）",
    btn_gen_derp: "生成部署方案", btn_verify_derp: "实时验通 (TLS + STUN)",
    copied: "已复制到剪贴板", refreshed: "已完成最新链路探测", no_issues: "未检测到代理/路由/MTU 冲突，当前环境干净。",
  },
  en: {
    nav_topology: "Topology", nav_matrix: "Matrix", nav_conflicts: "Conflicts", nav_derp: "Private DERP",
    btn_refresh: "Refresh", btn_copy: "Copy", kpi_health: "Health Score", kpi_direct: "Direct Ratio",
    kpi_latency: "Latency P50 / P95", kpi_conflicts: "Proxy & Route Conflicts",
    sec_topology: "Full-Mesh Topology (Click Node for Root-Cause Inspector)",
    sec_topology_sub: "Solid emerald = direct UDP, dashed amber = DERP relay, red = hijack or offline",
    leg_direct: "Direct", leg_derp: "DERP Relay", leg_err: "Offline / Hijack",
    inspector_hint: "Click any peer node above to inspect control plane, ARP, SSH banner, and remediation.",
    sec_derp_ladder: "DERP Latency Ladder & NAT Profile",
    sec_derp_ladder_sub: "Deploy custom Region 900+ private DERP for sub-20ms fallback",
    sec_matrix: "Direct vs DERP Matrix & Offline Root-Cause",
    sec_matrix_sub: "Triangulates Tailscale/WireGuard control plane, LAN ARP/probes, and SSH banners",
    flt_all: "All", flt_direct: "Direct", flt_derp: "DERP Relay", flt_attn: "Attention / Offline",
    th_node: "Peer", th_ip: "Mesh / LAN IP", th_path: "Path", th_rtt: "Latency Heatbar", th_diagnosis: "Root-Cause & Fix",
    sec_conflicts: "WSL2 / Local Proxy Conflict Audit",
    sec_conflicts_sub: "Checks Fake-IP (198.18/15), TUN hijacking 100.64/10, MagicDNS, and MTU blackholes",
    sec_fixes: "Ready-to-Paste Remediation Snippets", sec_fixes_sub: "Mihomo / Clash Meta · sing-box · WSL2 · MTU Clamp",
    sec_derp_builder: "Authenticated Private DERP Orchestrator & Live Verifier",
    sec_derp_builder_sub: "Generates --verify-clients docker-compose.yml + Tailscale ACL and runs HTTPS + RFC 5389 STUN checks",
    lbl_host: "Public IP or Domain", lbl_verify_clients: "Enable --verify-clients authentication (blocks unauthorized public relays)",
    btn_gen_derp: "Generate Plan", btn_verify_derp: "Verify Live (TLS + STUN)",
    copied: "Copied to clipboard", refreshed: "Fresh probe completed", no_issues: "No Fake-IP, TUN, WSL2, or MTU conflicts found.",
  },
};

const $ = (id) => document.getElementById(id);
const t = (key) => (I18N[state.lang] && I18N[state.lang][key]) || key;

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[m]));
}

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 2200);
}

function applyThemeAndLang() {
  document.documentElement.setAttribute("data-theme", state.theme);
  $("btnTheme").textContent = state.theme === "light" ? "☾" : "☀";
  $("btnLang").textContent = state.lang === "zh" ? "EN" : "中文";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  if (state.report) renderAll(state.report);
}

async function fetchReport(refresh = false) {
  try {
    const res = await fetch(refresh ? "/api/refresh" : "/api/report", { method: refresh ? "POST" : "GET" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.report = await res.json();
    renderAll(state.report);
    if (refresh) showToast(t("refreshed"));
  } catch (err) {
    showToast(`Load failed: ${err.message}`);
  }
}

function renderAll(rep) {
  renderKPIs(rep);
  renderTopology(rep);
  renderDERPLadder(rep.snapshot);
  renderMatrix(rep);
  renderConflicts(rep.conflicts);
}

function renderKPIs(rep) {
  const mode = $("modeBadge");
  mode.textContent = rep.demo_mode ? "DEMO MODE" : "LIVE MESH";
  mode.className = `pill ${rep.demo_mode ? "pill-brand" : "pill-ok"}`;
  $("updatedAt").textContent = new Date(rep.generated_at).toLocaleTimeString();

  $("kpiScore").textContent = `${rep.overall_score}/100`;
  $("kpiGrade").textContent = `Grade ${rep.overall_grade}`;
  $("kpiGrade").className = `pill ${rep.overall_score >= 80 ? "pill-ok" : rep.overall_score >= 60 ? "pill-warn" : "pill-crit"}`;
  const ring = $("scoreRing");
  const circ = 113.1;
  ring.style.strokeDashoffset = String(circ * (1 - rep.overall_score / 100));
  ring.style.stroke = rep.overall_score >= 80 ? "var(--ok)" : rep.overall_score >= 60 ? "var(--warn)" : "var(--crit)";
  $("kpiSelf").textContent = `${rep.snapshot.self.name} (${rep.snapshot.self.mesh_ip || "local"})`;

  const m = rep.matrix;
  $("kpiDirectPct").textContent = `${m.direct_ratio_pct.toFixed(1)}%`;
  $("kpiPeerCount").textContent = `${m.total_peers} peers`;
  $("kpiPathChips").innerHTML = [
    `<span class="pill pill-ok">${m.direct_peers} Direct</span>`,
    `<span class="pill pill-warn">${m.derp_peers} DERP</span>`,
    `<span class="pill pill-crit">${m.offline_peers + m.hijacked_peers} Down/Hijack</span>`,
  ].join("");

  $("kpiLatency").textContent = `${m.p50_latency_ms.toFixed(1)} / ${m.p95_latency_ms.toFixed(1)} ms`;
  $("kpiPrefDerp").textContent = rep.snapshot.nat.preferred_derp_name || "DERP";
  $("kpiNatSummary").textContent = `UDP:${rep.snapshot.nat.udp ? "OK" : "NO"} · IPv6:${rep.snapshot.nat.ipv6 ? "OK" : "NO"} · SymNAT:${rep.snapshot.nat.mapping_varies_by_dest_ip ? "YES" : "NO"}`;

  $("kpiConflictCount").textContent = String(rep.conflicts.issues.length);
  $("kpiMtuBadge").textContent = `MTU ${rep.conflicts.mtu.interface_mtu}→${rep.conflicts.mtu.recommended_mtu}`;
  $("kpiMtuBadge").className = `pill ${rep.conflicts.mtu.blackhole ? "pill-warn" : "pill-ok"}`;
  $("kpiProxyEnv").textContent = rep.conflicts.env.detected_proxy || (rep.conflicts.env.is_wsl2 ? "WSL2 Clean" : rep.conflicts.env.os);
}

function renderTopology(rep) {
  const svg = $("topoSvg");
  const peers = rep.snapshot.peers || [];
  const probesByName = new Map((rep.probes || []).map((p) => [p.peer_name, p]));
  const cx = 360;
  const cy = 200;
  const rx = 250;
  const ry = 138;

  const lines = [];
  const nodes = [];

  peers.forEach((p, idx) => {
    const angle = (Math.PI * 2 * idx) / Math.max(peers.length, 1) - Math.PI / 2;
    const x = cx + Math.cos(angle) * rx;
    const y = cy + Math.sin(angle) * ry;
    const pr = probesByName.get(p.name);
    const stroke = p.link_mode === "direct" ? "var(--ok)" : p.link_mode === "derp" ? "var(--warn)" : "var(--crit)";
    const dash = p.link_mode === "direct" ? "" : p.link_mode === "derp" ? 'stroke-dasharray="7 5"' : 'stroke-dasharray="3 5"';
    const mx = (cx + x) / 2 + (p.link_mode === "derp" ? 18 : 0);
    const my = (cy + y) / 2 - (p.link_mode === "derp" ? 18 : 0);

    lines.push(`<path d="M ${cx} ${cy} Q ${mx} ${my} ${x} ${y}" fill="none" stroke="${stroke}" stroke-width="2" ${dash} opacity="0.82"/>`);
    const label = p.link_mode === "direct" ? `${p.latency_ms.toFixed(1)}ms` : p.link_mode === "derp" ? `DERP(${p.relay}) ${p.latency_ms.toFixed(0)}ms` : (pr ? pr.reason.split("_")[0] : "DOWN");
    lines.push(`<rect x="${mx - 34}" y="${my - 10}" width="68" height="18" rx="9" fill="var(--surface)" stroke="${stroke}" stroke-width="1"/>`);
    lines.push(`<text x="${mx}" y="${my + 3}" text-anchor="middle" font-size="9.5" font-weight="600" fill="${stroke}">${esc(label)}</text>`);

    const subText = pr && pr.severity !== "ok" ? (state.lang === "zh" ? pr.title_zh.slice(0, 14) : pr.reason) : (p.region || p.mesh_ip);
    nodes.push(`
      <g class="topo-node" data-peer="${esc(p.name)}" transform="translate(${x}, ${y})">
        <rect x="-66" y="-22" width="132" height="44" rx="11" fill="var(--surface)" stroke="${stroke}" stroke-width="1.6"/>
        <circle cx="-51" cy="0" r="4.5" fill="${stroke}"/>
        <text x="-40" y="-3" font-size="11" font-weight="700" fill="var(--text)">${esc(p.name.slice(0, 16))}</text>
        <text x="-40" y="12" font-size="9.5" fill="var(--muted)">${esc(subText)}</text>
      </g>
    `);
  });

  const selfNode = `
    <g transform="translate(${cx}, ${cy})">
      <circle r="44" fill="var(--brand-soft)" opacity="0.7"/>
      <circle r="34" fill="var(--surface)" stroke="var(--brand)" stroke-width="2.2"/>
      <text y="-3" text-anchor="middle" font-size="11" font-weight="700" fill="var(--brand)">SELF</text>
      <text y="12" text-anchor="middle" font-size="9.5" fill="var(--text-sec)">${esc(rep.snapshot.self.mesh_ip || "local")}</text>
    </g>
  `;

  svg.innerHTML = lines.join("") + nodes.join("") + selfNode;
  svg.querySelectorAll(".topo-node").forEach((el) => {
    el.addEventListener("click", () => inspectNode(el.dataset.peer));
  });
}

function inspectNode(name) {
  const rep = state.report;
  const peer = (rep.snapshot.peers || []).find((p) => p.name === name);
  const pr = (rep.probes || []).find((p) => p.peer_name === name);
  if (!peer || !pr) return;

  const badgeCls = pr.severity === "ok" ? "pill-ok" : pr.severity === "warning" ? "pill-warn" : "pill-crit";
  const title = state.lang === "zh" ? pr.title_zh : pr.title_en;
  const summary = state.lang === "zh" ? pr.summary_zh : pr.summary_en;
  const action = state.lang === "zh" ? pr.action_zh : pr.action_en;

  $("nodeInspector").innerHTML = `
    <div class="inspector-head">
      <div><strong>${esc(peer.name)}</strong> <span class="mono small muted">${esc(peer.mesh_ip)} ${peer.lan_ip ? "· LAN " + esc(peer.lan_ip) : ""}</span></div>
      <span class="pill ${badgeCls}">${esc(pr.reason)}</span>
    </div>
    <div class="small"><strong>${esc(title)}</strong> — ${esc(summary)}</div>
    <div class="small muted" style="margin-top:4px;">Action: ${esc(action)} ${pr.ssh_banner ? "· Banner: " + esc(pr.ssh_banner) : ""}</div>
    <div class="kpi-chips" style="margin-top:8px;">
      ${(pr.signals || []).map((s) => `<span class="pill pill-neutral mono">${esc(s)}</span>`).join("")}
    </div>
  `;
}

function renderDERPLadder(snap) {
  const regions = snap.derp_regions || [];
  const maxMs = Math.max(250, ...regions.map((r) => r.latency_ms || 0));
  $("derpLadder").innerHTML = regions.map((r) => {
    const pct = Math.min(100, Math.max(4, (r.latency_ms / maxMs) * 100));
    const color = r.custom ? "var(--brand)" : r.latency_ms < 80 ? "var(--ok)" : r.latency_ms < 160 ? "var(--warn)" : "var(--crit)";
    return `
      <div class="derp-row">
        <span class="small"><strong>${esc(r.code)}</strong> ${r.custom ? '<span class="pill pill-brand">900+</span>' : ""}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${pct.toFixed(1)}%;background:${color};"></div></div>
        <span class="mono small" style="text-align:right;">${r.latency_ms.toFixed(1)}ms</span>
      </div>
    `;
  }).join("") || `<div class="muted small">No DERP regions reported.</div>`;

  const nat = snap.nat || {};
  $("natGrid").innerHTML = [
    `<span class="pill ${nat.udp ? "pill-ok" : "pill-crit"}">UDP ${nat.udp ? "Open" : "Blocked"}</span>`,
    `<span class="pill ${nat.ipv4 ? "pill-ok" : "pill-neutral"}">IPv4 ${nat.ipv4 ? "Yes" : "No"}</span>`,
    `<span class="pill ${nat.ipv6 ? "pill-ok" : "pill-neutral"}">IPv6 ${nat.ipv6 ? "Yes" : "No"}</span>`,
    `<span class="pill ${nat.mapping_varies_by_dest_ip ? "pill-warn" : "pill-ok"}">${nat.mapping_varies_by_dest_ip ? "Symmetric NAT" : "Cone NAT"}</span>`,
  ].join("");
}

function renderMatrix(rep) {
  const probes = new Map((rep.probes || []).map((p) => [p.peer_name, p]));
  const rows = (rep.matrix.rows || []).filter((r) => {
    if (state.filter === "direct") return r.link_mode === "direct";
    if (state.filter === "derp") return r.link_mode === "derp";
    if (state.filter === "attention") {
      const pr = probes.get(r.peer_name);
      return r.link_mode !== "direct" || (pr && pr.severity !== "ok");
    }
    return true;
  });

  $("matrixBody").innerHTML = rows.map((r) => {
    const pr = probes.get(r.peer_name);
    const pct = r.latency_ms > 0 ? Math.min(100, Math.max(5, (r.latency_ms / 320) * 100)) : 0;
    const barColor = r.link_mode === "direct" ? "var(--ok)" : r.link_mode === "derp" ? "var(--warn)" : "var(--crit)";
    const sevCls = !pr || pr.severity === "ok" ? "pill-ok" : pr.severity === "warning" ? "pill-warn" : "pill-crit";
    const diagTitle = pr ? (state.lang === "zh" ? pr.title_zh : pr.title_en) : r.path_detail;
    const action = pr ? (state.lang === "zh" ? pr.action_zh : pr.action_en) : "";

    return `
      <tr>
        <td><strong>${esc(r.peer_name)}</strong><div class="small muted">${esc(r.provider)} · ${esc(r.region || r.os)}</div></td>
        <td class="mono small">${esc(r.mesh_ip || "-")}<div class="muted">${pr && pr.lan_ip ? "LAN " + esc(pr.lan_ip) : ""}</div></td>
        <td><span class="pill ${r.link_mode === "direct" ? "pill-ok" : r.link_mode === "derp" ? "pill-warn" : "pill-crit"}">${esc(r.path_detail)}</span></td>
        <td style="min-width:140px;">
          <div class="mono small">${r.latency_ms > 0 ? r.latency_ms.toFixed(1) + " ms" : "--"}</div>
          <div class="bar-track" style="margin-top:4px;"><div class="bar-fill" style="width:${pct}%;background:${barColor};"></div></div>
        </td>
        <td>
          <span class="pill ${sevCls}">${esc(pr ? pr.reason : r.quality)}</span>
          <div class="small" style="margin-top:4px;"><strong>${esc(diagTitle)}</strong></div>
          <div class="small muted">${esc(action)}</div>
        </td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="5" class="muted">No matching peers.</td></tr>`;
}

function renderConflicts(cnf) {
  const mtu = cnf.mtu;
  $("mtuCard").innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
      <strong>MTU: ${esc(mtu.interface)} (${mtu.interface_mtu} B → Path ${mtu.path_mtu || "?"} B)</strong>
      <span class="pill ${mtu.blackhole ? "pill-warn" : "pill-ok"}">${mtu.blackhole ? "Clamp to " + mtu.recommended_mtu : "MTU OK"}</span>
    </div>
    <div class="small muted" style="margin-top:4px;">${esc(mtu.note)}</div>
  `;

  $("issueList").innerHTML = (cnf.issues || []).map((iss) => `
    <div class="issue-card ${iss.severity === "critical" ? "critical" : ""}">
      <div class="issue-title">
        <span class="pill ${iss.severity === "critical" ? "pill-crit" : "pill-warn"}">${esc(iss.code)}</span>
        <span>${esc(state.lang === "zh" ? iss.title_zh : iss.title_en)}</span>
      </div>
      <div class="small muted">${esc(state.lang === "zh" ? iss.detail_zh : iss.detail_en)}</div>
      <div class="mono small muted" style="margin-top:4px;">${esc(iss.evidence)}</div>
    </div>
  `).join("") || `<div class="pill pill-ok">${esc(t("no_issues"))}</div>`;

  const fixes = cnf.fixes || [];
  $("fixTabs").innerHTML = fixes.map((f, i) => `
    <button class="chip ${i === state.activeFixIdx ? "active" : ""}" data-fix-idx="${i}">${esc(f.tool)}</button>
  `).join("");
  $("fixTabs").querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeFixIdx = Number(btn.dataset.fixIdx);
      renderConflicts(cnf);
    });
  });

  const active = fixes[state.activeFixIdx];
  if (active) {
    $("fixCaption").textContent = state.lang === "zh" ? active.title_zh : active.title_en;
    $("fixCode").textContent = active.code;
  }
}

async function generateDERPPlan() {
  const payload = {
    host: $("derpHost").value.trim(),
    region_id: Number($("derpRegionId").value) || 901,
    region_code: $("derpRegionCode").value.trim(),
    region_name: $("derpRegionName").value.trim(),
    https_port: Number($("derpPort").value) || 8443,
    stun_port: Number($("derpStunPort").value) || 3478,
    verify_clients: $("derpVerifyClients").checked,
  };
  try {
    const res = await fetch("/api/derp/plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    state.derpPlan = data;
    renderDERPCode();
  } catch (err) {
    showToast(`DERP plan error: ${err.message}`);
  }
}

function renderDERPCode() {
  if (!state.derpPlan) return;
  const p = state.derpPlan;
  $("derpCode").textContent =
    state.activeDerpTab === "acl" ? p.tailscale_acl_json :
    state.activeDerpTab === "fw" ? p.firewall_commands : p.docker_compose_yml;
}

async function verifyDERPLive() {
  const box = $("derpVerifyBox");
  box.innerHTML = `<span class="pill pill-neutral">Probing HTTPS + RFC 5389 UDP STUN...</span>`;
  try {
    const res = await fetch("/api/derp/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        host: $("derpHost").value.trim(),
        https_port: Number($("derpPort").value) || 8443,
        stun_port: Number($("derpStunPort").value) || 3478,
        insecure: true,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    box.innerHTML = `
      <div class="kpi-chips">
        <span class="pill ${data.https_ok ? "pill-ok" : "pill-crit"}">HTTPS :${data.https_port} ${data.https_ok ? `OK (${data.https_ms}ms)` : "FAIL"}</span>
        <span class="pill ${data.stun_ok ? "pill-ok" : "pill-crit"}">STUN :${data.stun_port}/udp ${data.stun_ok ? `OK (${data.stun_ms}ms · ${esc(data.stun_mapped_ip)})` : "FAIL"}</span>
      </div>
      ${data.https_error || data.stun_error ? `<div class="small muted mono" style="margin-top:6px;">${esc(data.https_error || "")} ${esc(data.stun_error || "")}</div>` : ""}
    `;
  } catch (err) {
    box.innerHTML = `<span class="pill pill-crit">${esc(err.message)}</span>`;
  }
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(t("copied"));
  } catch (err) {
    showToast(`Clipboard blocked: ${err.message}`);
  }
}

function bindEvents() {
  $("btnRefresh").addEventListener("click", () => fetchReport(true));
  $("btnLang").addEventListener("click", () => {
    state.lang = state.lang === "zh" ? "en" : "zh";
    localStorage.setItem("mdoc_lang", state.lang);
    applyThemeAndLang();
  });
  $("btnTheme").addEventListener("click", () => {
    state.theme = state.theme === "light" ? "dark" : "light";
    localStorage.setItem("mdoc_theme", state.theme);
    applyThemeAndLang();
  });
  $("filterBar").querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("filterBar").querySelectorAll(".chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.filter = btn.dataset.filter;
      if (state.report) renderMatrix(state.report);
    });
  });
  $("derpTabs").querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("derpTabs").querySelectorAll(".chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.activeDerpTab = btn.dataset.derpTab;
      renderDERPCode();
    });
  });
  $("derpForm").addEventListener("submit", (e) => {
    e.preventDefault();
    generateDERPPlan();
  });
  $("btnVerifyDerp").addEventListener("click", verifyDERPLive);
  $("btnCopyFix").addEventListener("click", () => copyText($("fixCode").textContent));
  $("btnCopyDerp").addEventListener("click", () => copyText($("derpCode").textContent));
}

bindEvents();
applyThemeAndLang();
fetchReport(false);
generateDERPPlan();
