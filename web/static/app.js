"use strict";

const app = document.getElementById("app");
const errorBanner = document.getElementById("error-banner");
const errorText = document.getElementById("error-text");
const errorClose = document.getElementById("error-close");
const actorOutput = document.getElementById("actor-value");
const navLinks = Array.from(document.querySelectorAll("[data-nav]"));
const contextTitle = document.getElementById("context-title");
const logoutButton = document.getElementById("logout-button");
let currentIdentity = null;

const caseFilters = {
  status: "",
  severity: "",
  scenario_id: "",
  limit: "100",
};

let viewToken = 0;
let auditFilter = "key";
let auditSearch = "";
let approvalActionMap = new Map();
let toastTimer = null;

const STATUS_LABELS = {
  new: "新告警",
  triaged: "已分诊",
  investigating: "调查中",
  verifying: "验证中",
  awaiting_approval: "等待审批",
  executing: "执行中",
  contained: "已遏制",
  closed: "已关闭",
  needs_human: "需人工",
  proposed: "已提议",
  pending_approval: "待审批",
  approved: "已批准",
  rejected: "已拒绝",
  blocked_by_policy: "策略阻断",
  executed: "已执行",
  rolled_back: "已回滚",
  failed: "失败",
  supported: "已支持",
  refuted: "已反驳",
  insufficient: "证据不足",
};

const STATUS_OPTIONS = [
  "new",
  "triaged",
  "investigating",
  "verifying",
  "awaiting_approval",
  "executing",
  "contained",
  "closed",
  "needs_human",
];

const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"];
const SEVERITY_LABELS = { critical: "严重", high: "高", medium: "中", low: "低" };
const RISK_OPTIONS = ["L0", "L1", "L2", "L3"];
const RESOLUTION_OPTIONS = [
  ["true_positive", "确认事件"],
  ["false_positive", "误报"],
  ["duplicate", "重复事件"],
  ["risk_accepted", "接受风险"],
  ["other", "其他"],
];
const ACTION_TYPES = [
  "isolate_host",
  "disable_user",
  "block_domain",
  "block_ip",
  "kill_process",
  "remove_file",
];
const TARGET_TYPES = ["host", "user", "ip", "domain", "file", "process", "cloud_resource", "other"];

const PRIORITY = {
  critical: { key: "p1", badge: "P1 紧急", label: "紧急", rank: 0 },
  high: { key: "p2", badge: "P2 高", label: "高", rank: 1 },
  medium: { key: "p3", badge: "P3 中", label: "中", rank: 2 },
  low: { key: "p4", badge: "P4 低", label: "低", rank: 3 },
};
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const ACTION_PRESETS = {
  block_ip: { risk: "L1", target: "ip" },
  block_domain: { risk: "L1", target: "domain" },
  isolate_host: { risk: "L2", target: "host" },
  disable_user: { risk: "L2", target: "user" },
  kill_process: { risk: "L2", target: "process" },
  remove_file: { risk: "L2", target: "file" },
};

const ESCAPES = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

function esc(value) {
  return String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => ESCAPES[ch]);
}

function $(selector, root = document) {
  return root.querySelector(selector);
}

function $all(selector, root = document) {
  return Array.from(root.querySelectorAll(selector));
}

function getActor() {
  return currentIdentity ? currentIdentity.actor_id : "未登录";
}

function sessionToken() {
  return window.sessionStorage.getItem("soc-agent.token") || "";
}

function applySessionHeaders(headers) {
  const token = sessionToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
}

function encodePath(value) {
  return encodeURIComponent(String(value));
}

function newIdempotencyKey(prefix = "ui") {
  let suffix;
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    suffix = window.crypto.randomUUID();
  } else {
    suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  }
  return `${prefix}-${suffix}`;
}

class ApiError extends Error {
  constructor(message, { status = 0, code = "ERROR", traceId = "", details = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.traceId = traceId;
    this.details = details;
  }
}

async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = new Headers(options.headers || {});
  headers.set("Accept", "application/json");
  applySessionHeaders(headers);
  let payload;
  if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
    payload = JSON.stringify(options.body);
  }
  const response = await fetch(path, {
    method,
    headers,
    body: payload,
    credentials: "same-origin",
  });
  const raw = await response.text();
  let data = null;
  if (raw) {
    try {
      data = JSON.parse(raw);
    } catch {
      data = raw;
    }
  }
  if (!response.ok) {
    const error = data && typeof data === "object" ? data.error : null;
    throw new ApiError(
      (error && error.message) || `HTTP ${response.status}`,
      {
        status: response.status,
        code: (error && error.code) || "ERROR",
        traceId: (error && error.trace_id) || "",
        details: (error && error.details) || null,
      },
    );
  }
  return data;
}

async function apiText(path) {
  const headers = new Headers({ Accept: "text/markdown" });
  applySessionHeaders(headers);
  const response = await fetch(path, {
    headers,
    credentials: "same-origin",
  });
  const text = await response.text();
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const data = JSON.parse(text);
      if (data && data.error && data.error.message) message = data.error.message;
    } catch {
      /* keep HTTP status message */
    }
    throw new ApiError(message, { status: response.status });
  }
  return text;
}

function errorMessage(error) {
  if (error instanceof ApiError) {
    const trace = error.traceId ? ` · trace ${error.traceId}` : "";
    const details = error.details ? ` · ${JSON.stringify(error.details)}` : "";
    return `${error.code}: ${error.message}${details}${trace}`;
  }
  return error && error.message ? error.message : String(error);
}

function showError(error) {
  errorText.textContent = errorMessage(error);
  errorBanner.hidden = false;
  if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
    toast(errorMessage(error), "error");
  }
}

function clearError() {
  errorBanner.hidden = true;
  errorText.textContent = "";
}

function toast(message, kind = "success") {
  let node = document.getElementById("toast");
  if (!node) {
    node = document.createElement("div");
    node.id = "toast";
    node.className = "toast";
    node.setAttribute("role", "status");
    document.body.appendChild(node);
  }
  node.dataset.kind = kind;
  node.textContent = message;
  node.hidden = false;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    node.hidden = true;
  }, 4000);
}

function statusLabel(status) {
  return STATUS_LABELS[status] || status || "unknown";
}

function statusBadge(status) {
  return `<span class="badge" data-status="${esc(status)}">${esc(statusLabel(status))}</span>`;
}

function severityBadge(severity) {
  return `<span class="severity" data-severity="${esc(severity)}">${esc(SEVERITY_LABELS[severity] || severity || "—")}</span>`;
}

function priorityInfo(severity) {
  return PRIORITY[severity] || PRIORITY.low;
}

function priorityBadge(severity) {
  const info = priorityInfo(severity);
  return `<span class="priority" data-priority="${info.key}">${esc(info.badge)}</span>`;
}

function riskRank(tier) {
  const index = RISK_OPTIONS.indexOf(String(tier || ""));
  return index < 0 ? 0 : index;
}

function attentionRank(status) {
  if (status === "needs_human") return 0;
  if (status === "awaiting_approval") return 1;
  if (status === "closed") return 3;
  return 2;
}

function sortCaseItems(items) {
  return [...items].sort((a, b) => {
    const closedA = a.status === "closed" ? 1 : 0;
    const closedB = b.status === "closed" ? 1 : 0;
    if (closedA !== closedB) return closedA - closedB;
    const severityA = SEVERITY_RANK[a.severity] ?? 4;
    const severityB = SEVERITY_RANK[b.severity] ?? 4;
    if (severityA !== severityB) return severityA - severityB;
    const attentionA = attentionRank(a.status);
    const attentionB = attentionRank(b.status);
    if (attentionA !== attentionB) return attentionA - attentionB;
    return String(b.updated_at || "").localeCompare(String(a.updated_at || ""));
  });
}

function attentionCount(items) {
  return items.filter(
    (item) => item.status === "needs_human" || item.status === "awaiting_approval",
  ).length;
}

function caseNextStep(caseData, actions) {
  if (caseData.status === "closed") return "案件已关闭";
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  if (pending) return `${pending} 个动作待审批`;
  const approved = actions.filter((action) => action.status === "approved").length;
  if (approved) return `${approved} 个动作待执行`;
  const claims = Array.isArray(caseData.claims) ? caseData.claims : [];
  const supported = claims.filter((claim) => claim.status === "supported").length;
  const unresolved = claims.filter(
    (claim) => claim.status === "insufficient" || claim.status === "refuted",
  ).length;
  if (supported && !actions.length) return "可提议响应动作";
  if (unresolved) return `${unresolved} 条 claim 待复核`;
  if (caseData.status === "needs_human") return "需人工结论";
  if (caseData.status === "awaiting_approval") return "等待审批";
  return statusLabel(caseData.status);
}

function riskBadge(tier) {
  return `<span class="badge" data-status="${esc(tier)}">${esc(tier || "—")}</span>`;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return esc(value);
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return esc(value);
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}

function shortHash(value, length = 16) {
  const text = String(value || "");
  return text.length > length ? `${text.slice(0, length)}…` : text;
}

function shortId(value) {
  const text = String(value || "");
  return text.length > 12 ? `${text.slice(0, 8)}…` : text;
}

function emptyState(message) {
  return `<div class="empty">${esc(message)}</div>`;
}

function options(values, selected, labels = null) {
  return values
    .map((value) => {
      const label = labels ? labels(value) : statusLabel(value);
      return `<option value="${esc(value)}"${value === selected ? " selected" : ""}>${esc(label)}</option>`;
    })
    .join("");
}

function parseObject(text, field, allowEmpty = false) {
  const trimmed = String(text || "").trim();
  if (!trimmed) {
    if (allowEmpty) return null;
    return {};
  }
  let value;
  try {
    value = JSON.parse(trimmed);
  } catch (error) {
    throw new Error(`${field} 不是合法 JSON: ${error.message}`);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${field} 必须是 JSON 对象`);
  }
  return value;
}

function setBusy(button, label = "处理中…") {
  if (!button) return () => {};
  const original = button.textContent;
  button.disabled = true;
  button.textContent = label;
  return () => {
    if (button.isConnected) {
      button.disabled = false;
      button.textContent = original;
    }
  };
}

function parseRoute() {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const parts = raw.split("/").filter(Boolean).map((part) => decodeURIComponent(part));
  if (!parts.length) return { name: "dashboard" };
  if (parts[0] === "dashboard") return { name: "dashboard" };
  if (parts[0] === "cases" && parts[1]) {
    return {
      name: "workspace",
      caseId: parts[1],
      view: parts[2] === "response" ? "response" : "investigation",
    };
  }
  if (parts[0] === "cases") return { name: "cases" };
  if (parts[0] === "approvals") return { name: "approvals" };
  if (parts[0] === "audit") return { name: "audit", caseId: parts[1] || "" };
  return { name: "dashboard" };
}

function updateNav(route) {
  const active = route.name === "workspace" ? "cases" : route.name;
  for (const link of navLinks) {
    link.classList.toggle("active", link.dataset.nav === active);
    if (link.dataset.nav === active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const titles = {
    dashboard: "看板",
    cases: "案件队列",
    approvals: "审批台",
    audit: "审计与报告",
  };
  let title = titles[active] || "工作台";
  if (route.name === "workspace") {
    title = route.view === "response" ? "案件响应" : "案件调查";
  }
  if (contextTitle) contextTitle.textContent = title;
  document.title = `${title} · SOC-Agent`;
}

function renderRoute() {
  if (!currentIdentity) return;
  const route = parseRoute();
  stopDashboardPolling();
  updateNav(route);
  clearError();
  window.scrollTo(0, 0);
  if (route.name === "dashboard") {
    renderDashboardView();
  } else if (route.name === "workspace") {
    renderWorkspaceView(route.caseId, route.view);
  } else if (route.name === "approvals") {
    renderApprovalsView();
  } else if (route.name === "audit") {
    renderAuditView(route.caseId);
  } else {
    renderCasesView();
  }
}

/* ------------------------------------------------------------------ */
/* Case queue                                                          */
/* ------------------------------------------------------------------ */

async function renderCasesView() {
  const token = ++viewToken;
  const filters = caseFilters;
  app.innerHTML = `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>案件队列</h1>
          <p>从告警到证据、claim、受控动作的单一工作队列；默认按优先级排序。</p>
        </div>
        <button type="button" id="refresh-cases">刷新</button>
      </div>
      <form class="toolbar" id="case-filters">
        <div class="field">
          <label for="filter-status">状态</label>
          <select id="filter-status" name="status">
            <option value="">全部状态</option>
            ${options(STATUS_OPTIONS, filters.status)}
          </select>
        </div>
        <div class="field">
          <label for="filter-severity">严重度</label>
          <select id="filter-severity" name="severity">
            <option value="">全部严重度</option>
            ${options(SEVERITY_OPTIONS, filters.severity, (value) => value)}
          </select>
        </div>
        <div class="field wide">
          <label for="filter-scenario">场景 ID</label>
          <input id="filter-scenario" name="scenario_id" value="${esc(filters.scenario_id)}" placeholder="例如 w4-excytin-incident-38" spellcheck="false">
        </div>
        <div class="field">
          <label for="filter-limit">数量</label>
          <select id="filter-limit" name="limit">
            ${["20", "50", "100"].map((value) => `<option value="${value}"${value === filters.limit ? " selected" : ""}>${value}</option>`).join("")}
          </select>
        </div>
        <button type="submit" class="primary">应用</button>
        <button type="button" class="ghost" id="clear-filters">清空</button>
      </form>
      <div id="case-summary"></div>
      <div id="case-results"><p class="loading">正在加载案件...</p></div>
    </section>
  `;

  const form = $("#case-filters");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const data = new FormData(form);
    caseFilters.status = String(data.get("status") || "");
    caseFilters.severity = String(data.get("severity") || "");
    caseFilters.scenario_id = String(data.get("scenario_id") || "").trim();
    caseFilters.limit = String(data.get("limit") || "100");
    renderCasesView();
  });
  $("#clear-filters").addEventListener("click", () => {
    caseFilters.status = "";
    caseFilters.severity = "";
    caseFilters.scenario_id = "";
    caseFilters.limit = "100";
    renderCasesView();
  });
  $("#refresh-cases").addEventListener("click", () => renderCasesView());

  const query = new URLSearchParams();
  if (filters.status) query.set("status", filters.status);
  if (filters.severity) query.set("severity", filters.severity);
  if (filters.scenario_id) query.set("scenario_id", filters.scenario_id);
  query.set("limit", filters.limit || "100");

  try {
    const data = await api(`/v1/cases?${query.toString()}`);
    if (token !== viewToken) return;
    const items = Array.isArray(data.items) ? data.items : [];
    renderCaseResults(items);
  } catch (error) {
    if (token !== viewToken) return;
    $("#case-results").innerHTML = emptyState("案件加载失败，请检查服务状态后重试。");
    showError(error);
  }
}

function renderCaseResults(items) {
  const summary = $("#case-summary");
  const results = $("#case-results");
  if (!summary || !results) return;
  const sorted = sortCaseItems(items);
  const counts = {
    total: sorted.length,
    priority: sorted.filter(
      (item) => item.severity === "critical" || item.severity === "high",
    ).length,
    needsHuman: sorted.filter((item) => item.status === "needs_human").length,
    approval: sorted.filter((item) => item.status === "awaiting_approval").length,
  };
  const pending = attentionCount(sorted);
  const highest = sorted.length ? priorityInfo(sorted[0].severity) : null;
  const attention = !sorted.length
    ? ""
    : counts.priority
      ? `<p class="attention" data-tone="alert"><span class="dot" aria-hidden="true"></span>${counts.priority} 件 P1/P2 高优先级案件，优先处置。</p>`
      : `<p class="attention"><span class="dot" aria-hidden="true"></span>当前最高优先级 ${esc(highest.badge)} · ${pending} 件待处理</p>`;
  summary.innerHTML = `
    <div class="overview">
      <div class="overview-item"><span>筛选结果</span><strong>${counts.total}</strong></div>
      <div class="overview-item"><span>P1 / P2</span><strong class="${counts.priority ? "alert" : ""}">${counts.priority}</strong></div>
      <div class="overview-item"><span>需人工</span><strong class="warn">${counts.needsHuman}</strong></div>
      <div class="overview-item"><span>等待审批</span><strong>${counts.approval}</strong></div>
    </div>
    ${attention}
  `;
  if (!sorted.length) {
    results.innerHTML = `<section class="surface">${emptyState("没有匹配的案件。调整筛选条件，或先运行本地 demo seed。")}</section>`;
    return;
  }
  results.innerHTML = `
    <section class="surface">
      <div class="surface-head">
        <h2>案件</h2>
        <span class="meta">优先级 · 关注状态 · 更新时间</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>案件</th>
              <th>优先级</th>
              <th>状态</th>
              <th>严重度</th>
              <th>证据 / 告警</th>
              <th>场景</th>
              <th>更新时间</th>
            </tr>
          </thead>
          <tbody>
            ${sorted.map(caseRow).join("")}
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function caseRow(item) {
  const info = priorityInfo(item.severity);
  return `
    <tr data-priority="${info.key}">
      <td>
        <a class="case-link" href="#/cases/${encodePath(item.case_id)}">${esc(item.title || item.case_id)}</a>
        <span class="sub mono">${esc(shortId(item.case_id))}</span>
      </td>
      <td>${priorityBadge(item.severity)}</td>
      <td>${statusBadge(item.status)}</td>
      <td>${severityBadge(item.severity)}</td>
      <td class="num">${Number(item.evidence_count || 0)} / ${Number(item.alert_count || 0)}</td>
      <td class="mono">${item.scenario_id ? esc(item.scenario_id) : '<span class="muted">—</span>'}</td>
      <td class="num" title="${esc(item.updated_at || "")}">${formatTime(item.updated_at)}</td>
    </tr>
  `;
}

/* ------------------------------------------------------------------ */
/* Case workspace                                                      */
/* ------------------------------------------------------------------ */

async function renderWorkspaceView(caseId, view = "investigation") {
  const token = ++viewToken;
  const mode = view === "response" ? "response" : "investigation";
  app.innerHTML = `<p class="loading">正在加载案件${mode === "response" ? "响应" : "调查"}视图...</p>`;
  try {
    const base = `/v1/cases/${encodePath(caseId)}`;
    const [report, graph] = await Promise.all([api(`${base}/report`), api(`${base}/graph`)]);
    if (token !== viewToken) return;
    const caseData = report.case;
    const actions = Array.isArray(caseData.actions) ? caseData.actions : [];
    const snapshot = buildAiSnapshot(caseData, report, graph);
    app.innerHTML = `
      <section class="page">
        ${caseHeaderHtml(caseData, actions, mode, snapshot)}
        ${caseOpsHtml(caseData)}
        ${mode === "response" ? responseHtml(caseData, report, graph) : investigationHtml(caseData, report, graph, snapshot)}
      </section>
    `;
    wireWorkspace(caseData, report, graph, token, mode);
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = `
      <div class="empty">
        案件工作区加载失败。<br>
        <a href="#/cases">返回案件队列</a>
      </div>
    `;
    showError(error);
  }
}

function caseHeaderHtml(caseData, actions, mode, snapshot) {
  const id = encodePath(caseData.case_id);
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  const nextStep = caseNextStep(caseData, actions);
  return `
    <header class="case-header">
      <div class="case-head-main">
        <div class="crumbs">
          <a href="#/cases">案件队列</a>
          <span class="crumbs-sep" aria-hidden="true">/</span>
          <span>${mode === "response" ? "响应" : "调查"}</span>
        </div>
        <h1>${esc(caseData.title || caseData.case_id)}</h1>
        <div class="meta-row">
          ${statusBadge(caseData.status)}
          ${severityBadge(caseData.severity)}
          ${caseData.scenario_id ? `<span class="mono">${esc(caseData.scenario_id)}</span>` : ""}
          <span>版本 ${esc(caseData.state_version)}</span>
          <span class="mono">${esc(caseData.case_id)}</span>
        </div>
        <p class="case-conclusion"><span class="ai-tag">AI</span>${esc(snapshot.headline)}</p>
        <div class="next-step">
          <span class="muted">下一步</span>
          <strong>${esc(nextStep)}</strong>
        </div>
      </div>
      <div class="case-head-actions">
        <button type="button" id="refresh-workspace" data-refresh-workspace>刷新</button>
      </div>
    </header>
    <nav class="case-tabs" aria-label="案件视图">
      <a href="#/cases/${id}"${mode === "investigation" ? ' aria-current="page"' : ""}>调查</a>
      <a href="#/cases/${id}/response"${mode === "response" ? ' aria-current="page"' : ""}>响应${pending ? `<span class="tab-count">${pending}</span>` : ""}</a>
      <a href="#/audit/${id}">审计与报告</a>
    </nav>
  `;
}

function entityValues(graph, kind) {
  const raw = [];
  for (const node of graph.nodes || []) {
    const props = node.properties || {};
    if (node.type === "entity" && props.type === kind) {
      const value = String(props.value || node.label || "").trim();
      if (value && !raw.includes(value)) raw.push(value);
    }
  }
  const short = raw.filter((v) => !v.includes("."));
  const extra = raw.filter((v) => v.includes(".") && !short.some((x) => v.toLowerCase().startsWith(x.toLowerCase() + ".")));
  return short.concat(extra);
}

function evidenceLabel(summary) {
  const text = String(summary || "");
  const rules = [
    [/process injection/i, "进程注入"],
    [/scheduled task|task scheduler/i, "计划任务"],
    [/run key|asep/i, "自启动项"],
    [/ldap/i, "LDAP 侦察"],
    [/application window discovery/i, "窗口发现"],
    [/powershell.*(download|encoded)|download.*powershell/i, "PowerShell 下载/编码执行"],
    [/powershell/i, "PowerShell 执行"],
    [/docm|microsoft word|invoice/i, "恶意文档"],
    [/drop.*file|file.*drop/i, "可疑文件落地"],
  ];
  for (const [re, label] of rules) if (re.test(text)) return label;
  return "EDR 行为";
}

function buildAttackStages(evidence, claims, hosts) {
  const exfil = claims.find((c) => /exfiltrat|sensitive data|data theft|外传|数据.*(泄露|窃取)/i.test(String(c.text || ""))) || claims.find((c) => c.claim_type === "impact");
  const defs = [
    { key: "delivery", number: "01", label: "投递", re: /docm|xlsm|invoice|attachment|macro|winword/i, title: "恶意文档投递", empty: "未发现直接投递证据" },
    { key: "execution", number: "02", label: "执行", re: /powershell|command line|script|wscript|cscript/i, title: "PowerShell 执行", empty: "未发现执行证据" },
    { key: "persistence", number: "03", label: "持久化", re: /scheduled task|task scheduler|run key|asep|autorun/i, title: "计划任务与自启动", empty: "未发现持久化证据" },
    { key: "impact", number: "04", label: "影响", re: /injection|ldap|application window|remote|credential/i, title: "进程注入与横向关联", empty: "未发现影响证据" },
    { key: "exfil", number: "05", label: "外传", re: /exfiltrat|sensitive data|data theft|upload|外传/i, title: "数据外传待确认", empty: "未发现外传证据" },
  ];
  return defs.map((d) => {
    const rows = evidence.filter((e) => d.re.test(String(e.summary || "")));
    const labels = [...new Set(rows.map((e) => evidenceLabel(e.summary)))];
    let state = rows.length ? "evidence" : "empty";
    let title = d.title;
    let summary = labels.length ? labels.slice(0, 2).join(" · ") : d.empty;
    if (d.key === "impact" && hosts.length > 1) title = `跨 ${hosts.length} 台主机关联`;
    if (d.key === "exfil" && exfil && exfil.status === "insufficient") {
      state = "attention"; title = "数据外传待确认"; summary = "影响边界未被证据闭合";
    }
    return { ...d, rows, state, title, summary };
  });
}

function buildAiSnapshot(caseData, report, graph) {
  const claims = Array.isArray(caseData.claims) ? caseData.claims : [];
  const evidence = Array.isArray(report.evidence) ? report.evidence : [];
  const hosts = entityValues(graph, "host");
  const users = entityValues(graph, "user");
  const ips = entityValues(graph, "ip");
  const domains = entityValues(graph, "domain");
  const files = entityValues(graph, "file");
  const processes = entityValues(graph, "process");
  const supported = claims.filter((c) => c.status === "supported");
  const refuted = claims.filter((c) => c.status === "refuted");
  const insufficient = claims.filter((c) => c.status === "insufficient");
  const stages = buildAttackStages(evidence, claims, hosts);
  const covered = stages.filter((s) => s.rows.length).length;
  const avg = supported.length ? Math.round(supported.reduce((n, c) => n + Number(c.confidence || 0), 0) / supported.length * 100) : 0;
  const alerCount = Number(caseData.alert_count || evidence.length || 0);
  const reasons = [];
  if (covered >= 3) reasons.push(`同一事件覆盖 ${covered} 个攻击阶段，执行、持久化与影响面相互印证。`);
  if (supported.length) reasons.push(`${supported.length} 条关键判断由 EDR 证据支持，Claim 平均置信度 ${avg}%。`);
  if (hosts.length > 1) reasons.push(`影响范围跨 ${hosts.length} 台主机，不能按单点告警处理。`);
  if (insufficient.length) reasons.push(`${insufficient.length} 条判断仍为证据不足，影响边界需要人工确认。`);
  if (refuted.length) reasons.push(`${refuted.length} 条扩大化假设已被反证，AI 结论已收窄。`);
  const headline = covered >= 3 ? "已还原多阶段攻击链，建议立即人工复核" : "发现可疑活动，建议补充证据后处置";
  let recommendation = "继续补充证据，达到 supported 后再提议处置。";
  if (caseData.status === "closed") recommendation = "保留证据快照与审计链，作为复盘样本。";
  else if (caseData.status === "awaiting_approval") recommendation = "动作等待人工审批；批准后按回滚计划执行。";
  else if (supported.length >= 2 && hosts.length) recommendation = `优先隔离 ${hosts[0]}（L2 审批），核查计划任务与自启动项；暂不执行不可逆动作。`;
  const steps = [
    ["告警归并", `${alerCount} 条告警 → 1 个案件`, "去重与聚合"],
    ["实体提取", `${hosts.length} 主机 · ${users.length} 账号 · ${ips.length} IP`, "资产与身份关联"],
    ["假设生成", `${claims.length} 条 Claim`, "observation / inference / impact"],
    ["证据验证", `${supported.length} supported · ${refuted.length} refuted · ${insufficient.length} insufficient`, "CEV 证据约束"],
    ["处置建议", caseData.status === "awaiting_approval" ? "等待审批" : "人工复核", "保留回滚路径"],
  ];
  return { claims, evidence, hosts, users, ips, domains, files, processes, stages, covered, supported, refuted, insufficient, avg, headline, reasons: reasons.slice(0, 4), recommendation, steps };
}

function aiBriefHtml(s) {
  return `<section class="ai-brief">
    <div class="panel-head"><div><h2>为什么这个告警需要处理</h2></div><span class="ai-confidence">置信 ${s.avg}%</span></div>
    <p class="ai-headline">${esc(s.headline)}</p>
    <div class="ai-reason-list">${s.reasons.map((r) => `<div class="ai-reason"><p>${esc(r)}</p></div>`).join("")}</div>
    <div class="ai-recommendation"><strong>建议动作</strong><p>${esc(s.recommendation)}</p></div>
  </section>`;
}

function analysisChainHtml(s) {
  return `<section class="analysis-panel">
    <div class="panel-head"><div><h2>AgentSOC 分析链路</h2></div><span class="analysis-status">5 / 5 完成</span></div>
    <ol class="analysis-steps">${s.steps.map((x, i) => `<li class="analysis-step"><span class="analysis-index">${String(i + 1).padStart(2, "0")}</span><div class="analysis-body"><div class="analysis-title-row"><strong>${esc(x[0])}</strong><span class="analysis-method">${esc(x[2])}</span></div><p>${esc(x[1])}</p></div><b class="analysis-state">${i === 4 ? "复核" : "完成"}</b></li>`).join("")}</ol>
  </section>`;
}

function attackStageIcon(key) {
  const paths = {
    delivery: '<rect x="2.2" y="2.6" width="11.6" height="8.2" rx="1.4"></rect><path d="M2.8 3.5 8 7.2l5.2-3.7"></path><path d="M8 11v2.4"></path><path d="m6.7 12.1 1.3 1.4 1.3-1.4"></path>',
    execution: '<rect x="2" y="2.8" width="12" height="10.4" rx="1.6"></rect><path d="m4.9 6.1 2.1 1.9-2.1 1.9"></path><path d="M8.4 10h2.9"></path>',
    persistence: '<circle cx="8" cy="8" r="5.6"></circle><path d="M8 4.9V8l2.2 1.3"></path><path d="M2.2 4.2 3.5 2.9"></path>',
    impact: '<circle cx="8" cy="8" r="5.6"></circle><circle cx="8" cy="8" r="2.5"></circle><path d="M8 1.2v1.7M8 13.1v1.7M1.2 8h1.7M13.1 8h1.7"></path>',
    exfil: '<path d="M4.2 12.4H3.1a2.2 2.2 0 0 1-.4-4.4A3.6 3.6 0 0 1 9.4 6a2.9 2.9 0 0 1 3.5 2.7 2 2 0 0 1-.5 3.7h-.9"></path><path d="M8 13V7.4"></path><path d="m5.9 9.5 2.1-2.1 2.1 2.1"></path>',
  };
  return `<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${paths[key] || paths.impact}</svg>`;
}

function attackStateLabel(state) {
  if (state === "evidence") return "有证据";
  if (state === "attention") return "待确认";
  return "无证据";
}

function attackDetailHtml(stage) {
  const id = `attack-detail-${stage.key}`;
  const heading = `<div class="attack-detail-head"><div class="attack-detail-meta"><span class="attack-detail-num">${esc(stage.number)}</span><span>${esc(stage.label)}</span><span class="attack-detail-count">${stage.rows.length} 条证据</span></div><h3>${esc(stage.title)}</h3></div>`;
  if (!stage.rows.length) {
    const text = stage.state === "attention"
      ? "该阶段尚未形成可采信的证据：影响边界未被证据闭合，需人工确认后更新链路结论。"
      : `链路在此中断：${stage.empty || "该阶段没有直接证据"}；可补充该阶段遥测后重新分析。`;
    return `<div class="attack-detail" id="${esc(id)}" data-attack-detail="${esc(stage.key)}" role="region" aria-labelledby="attack-card-${esc(stage.key)}" hidden>${heading}<p class="attack-detail-gap" data-tone="${esc(stage.state)}">${esc(text)}</p></div>`;
  }
  const rows = stage.rows.map((evidence) => `
    <li class="attack-evidence-row">
      <p class="attack-evidence-summary">${esc(evidence.summary || "")}</p>
      <div class="attack-evidence-meta"><span class="mono">${esc(evidence.source_type || "unknown")} · ${esc(evidence.trust || "unknown")} · ${esc(formatDate(evidence.observed_at))}</span><span class="mono attack-evidence-id">${esc(shortId(evidence.evidence_id))}</span></div>
    </li>`).join("");
  const hint = stage.rows.length > 5 ? `<p class="attack-scroll-hint">共 ${stage.rows.length} 条证据，列表内可滚动查看</p>` : "";
  return `<div class="attack-detail" id="${esc(id)}" data-attack-detail="${esc(stage.key)}" role="region" aria-labelledby="attack-card-${esc(stage.key)}" hidden>${heading}<ul class="attack-evidence-list">${rows}</ul>${hint}</div>`;
}

function attackPathHtml(s) {
  const chevron = '<svg viewBox="0 0 8 8" width="8" height="8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M1.5 1.5 5 4 1.5 6.5"></path></svg>';
  const meter = s.stages.map((stage) => `<span data-state="${esc(stage.state)}"></span>`).join("");
  const cards = s.stages.map((stage, index) => {
    const next = s.stages[index + 1];
    let tone = "gap";
    if (next) {
      if (stage.rows.length && next.rows.length) tone = "solid";
      else if (next.state === "attention") tone = "attention";
    }
    const connector = next ? `<span class="attack-connector" data-tone="${tone}" aria-hidden="true">${chevron}</span>` : "";
    const flag = stage.state === "attention" ? '<span class="attack-flag">待人工确认</span>' : "";
    return `<li class="attack-step" data-state="${esc(stage.state)}" data-stage="${esc(stage.key)}">
      ${flag}
      <button type="button" class="attack-card" id="attack-card-${esc(stage.key)}" data-attack-stage="${esc(stage.key)}" aria-expanded="false" aria-controls="attack-detail-${esc(stage.key)}" aria-label="${esc(stage.number)} ${esc(stage.label)} ${esc(stage.title)}，${stage.rows.length} 条证据，${attackStateLabel(stage.state)}">
        <span class="attack-card-top"><span class="attack-icon">${attackStageIcon(stage.key)}</span><span class="attack-state">${attackStateLabel(stage.state)}</span></span>
        <span class="attack-card-meta"><span class="attack-num">${esc(stage.number)}</span><span class="attack-label">${esc(stage.label)}</span></span>
        <strong class="attack-title">${esc(stage.title)}</strong>
        <span class="attack-summary">${esc(stage.summary)}</span>
        <span class="attack-card-foot"><span>${stage.rows.length} 条证据</span><span class="attack-open"><span class="attack-open-show">${stage.rows.length ? "查看证据" : "查看说明"}</span><span class="attack-open-hide">收起</span></span></span>
      </button>
      ${connector}
    </li>`;
  }).join("");
  return `<section class="attack-panel">
    <div class="panel-head attack-head">
      <div><h2>攻击链路重建</h2><p class="attack-subtitle">按攻击阶段还原证据链，虚线标出仍缺证据的环节。</p></div>
      <div class="attack-status"><span class="analysis-status">${s.covered} / 5 阶段有证据</span><span class="attack-meter" aria-hidden="true">${meter}</span></div>
    </div>
    <div class="attack-canvas">
      <ol class="attack-path">${cards}</ol>
      <div class="attack-details">${s.stages.map(attackDetailHtml).join("")}</div>
      <div class="attack-legend">
        <span class="attack-legend-item" data-state="evidence"><i aria-hidden="true"></i>证据支撑</span>
        <span class="attack-legend-item" data-state="attention"><i aria-hidden="true"></i>待确认</span>
        <span class="attack-legend-item" data-state="empty"><i aria-hidden="true"></i>无证据</span>
        <span class="attack-legend-hint">点击阶段卡片查看证据</span>
      </div>
      <p class="attack-note">实线表示相邻阶段均有证据支撑，虚线表示证据缺口。${s.insufficient.length ? "数据外传仍待确认，需人工复核后再更新链路结论。" : "证据链已闭合。"}</p>
    </div>
  </section>`;
}

function entityMapHtml(s) {
  const groups = [
    ["受影响资产", s.hosts.concat(s.users), "asset"],
    ["执行与持久化", [...new Set(s.files.concat(s.processes))], "behavior"],
    ["外部与影响", s.ips.concat(s.domains), "external"],
  ];
  return `<section class="entity-map"><div class="surface-head"><div><h2>关键实体</h2></div><span class="meta">已折叠为 3 组</span></div><div class="entity-grid">${groups.map(([label, items, kind]) => `<div class="entity-group"><h3>${label}<span>${items.length}</span></h3><div class="entity-chips">${items.slice(0, 6).map((v) => `<span class="entity-chip" data-kind="${kind}" title="${esc(v)}">${esc(v)}</span>`).join("")}${items.length > 6 ? `<span class="entity-more">+${items.length - 6}</span>` : ""}</div></div>`).join("")}</div></section>`;
}

function toDateTimeLocal(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (number) => String(number).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function commentsHtml(items) {
  if (!Array.isArray(items) || !items.length) {
    return '<p class="muted small">还没有评论。</p>';
  }
  return items
    .map(
      (item) => `
        <article class="comment">
          <div class="comment-meta">
            <strong>${esc(item.author || "unknown")}</strong>
            <span class="mono small">${esc(formatTime(item.created_at))}</span>
          </div>
          <p>${esc(item.body || "")}</p>
        </article>
      `,
    )
    .join("");
}

async function loadCaseComments(caseId) {
  const list = $("#comments-list");
  if (!list) return;
  try {
    const data = await api(`/v1/cases/${encodePath(caseId)}/comments`);
    list.innerHTML = commentsHtml(data.items || []);
  } catch (error) {
    list.innerHTML = `<p class="muted small">${esc(errorMessage(error))}</p>`;
  }
}

function caseOpsHtml(caseData) {
  const tags = Array.isArray(caseData.tags) ? caseData.tags.join(", ") : "";
  return `
    <section class="surface case-ops" aria-label="案件运营">
      <div class="surface-head">
        <h2>案件运营</h2>
        <span class="meta">owner / SLA / 标签 / 评论</span>
      </div>
      <form id="case-ops-form" class="case-ops-grid">
        <label class="field"><span>负责人</span><input name="assignee" value="${esc(caseData.assignee || "")}" placeholder="user:analyst" autocomplete="off"></label>
        <label class="field"><span>SLA 截止</span><input type="datetime-local" name="sla_due_at" value="${esc(toDateTimeLocal(caseData.sla_due_at))}"></label>
        <label class="field"><span>标签</span><input name="tags" value="${esc(tags)}" placeholder="p1, edr" autocomplete="off"></label>
        <button type="submit" class="primary">保存</button>
      </form>
      <div class="case-ops-comments">
        <div class="comments-list" id="comments-list"><p class="muted small">正在加载评论...</p></div>
        <form id="comment-form" class="comment-form">
          <label class="field"><span>新增评论</span><textarea name="body" rows="3" maxlength="4000" placeholder="记录调查判断、交接说明或处置结果"></textarea></label>
          <div class="form-actions"><button type="submit" class="ghost">添加评论</button></div>
        </form>
      </div>
    </section>
  `;
}

function investigationHtml(caseData, report, graph, s) {
  const claims = s.claims;
  const evidence = s.evidence;
  const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph.edges) ? graph.edges : [];
  return `<div class="view-body">
    <div class="triage-grid">${aiBriefHtml(s)}${analysisChainHtml(s)}</div>
    ${attackPathHtml(s)}
    ${entityMapHtml(s)}
    <section class="surface">
      <div class="split-grid"><div class="split-col"><div class="surface-head"><h2>判断</h2><span class="meta">${claims.length} 条</span></div>${claims.length ? claims.map(claimCard).join("") : emptyState("该案件还没有判断结论。")}</div><div class="split-col"><div class="surface-head"><h2>证据</h2><span class="meta">${evidence.length} 条</span></div>${evidence.length ? evidence.map(evidenceCard).join("") : emptyState("该案件还没有证据。")}</div></div>
    </section>
    <details class="advanced-graph"><summary>高级：查看完整证据关系图 <span>${nodes.length} 节点 / ${edges.length} 边</span></summary><div class="advanced-graph-body">${renderGraph(graph)}<div class="graph-detail" id="graph-detail">点击节点查看属性。</div></div></details>
  </div>`;
}

function responseHtml(caseData, report, graph) {
  const claims = Array.isArray(caseData.claims) ? caseData.claims : [];
  const actions = Array.isArray(caseData.actions) ? caseData.actions : [];
  const pending = actions.filter((action) => action.status === "pending_approval");
  const closed = caseData.status === "closed";
  return `
    <div class="view-body">
      ${pending.length ? pendingCallout(pending.length) : ""}
      <div class="response-layout">
        <div class="response-col">
          ${actionsPanel(actions, caseData)}
          ${closed ? "" : proposePanel(caseData, claims, graph)}
        </div>
        <div class="response-col">
          ${decisionPanel(caseData, claims)}
          ${closed ? closedPanel(caseData) : closePanel(caseData)}
        </div>
      </div>
    </div>
  `;
}

function pendingCallout(count) {
  return `
    <section class="pending-callout" role="status" aria-label="待审批动作">
      <div>
        <strong>${count} 个动作等待审批</strong>
        <span class="hint">批准后才能执行；审批人必须与申请人不同。</span>
      </div>
      <a class="button-link" href="#/approvals">前往审批台</a>
    </section>
  `;
}

function actionsPanel(actions, caseData) {
  const pending = actions.filter((action) => action.status === "pending_approval").length;
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>动作队列</h2>
        <span class="meta">${actions.length} 个${pending ? ` · ${pending} 待审批` : ""}</span>
      </div>
      ${actions.length ? actions.map((action) => actionCard(action, caseData)).join("") : emptyState("该案件还没有动作。")}
    </section>
  `;
}

function decisionPanel(caseData, claims) {
  const counts = { supported: 0, refuted: 0, insufficient: 0 };
  for (const claim of claims) {
    if (Object.prototype.hasOwnProperty.call(counts, claim.status)) counts[claim.status] += 1;
  }
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>决策上下文</h2>
        <span class="meta">快照</span>
      </div>
      <div class="decision-metrics">
        <div class="metric"><span>supported 支持</span><strong class="ok">${counts.supported}</strong></div>
        <div class="metric"><span>refuted 反驳</span><strong class="alert">${counts.refuted}</strong></div>
        <div class="metric"><span>insufficient 不足</span><strong class="warn">${counts.insufficient}</strong></div>
      </div>
      <p class="small muted">
        证据快照
        <span class="mono hash" title="${esc(caseData.evidence_snapshot_hash || "")}">${esc(shortHash(caseData.evidence_snapshot_hash, 24))}</span>
      </p>
      <p class="small muted">当前共 ${claims.length} 条判断；只有状态为 supported 的判断可作为动作依据。</p>
    </section>
  `;
}

function claimCard(claim) {
  const confidence = Math.round(Number(claim.confidence || 0) * 100);
  const verified = claim.verified_at
    ? `<span class="small muted">已核实 ${formatTime(claim.verified_at)}</span>`
    : `<span class="small muted">未验证</span>`;
  return `
    <article class="claim-card">
      <div class="card-top">
        <div>
          <div class="card-title">${esc(claim.text)}</div>
          <div class="small muted mono">${esc(claim.claim_id)}</div>
        </div>
        ${statusBadge(claim.status)}
      </div>
      <p class="small muted">
        ${esc(claim.claim_type)} · 置信度 ${confidence}% · 支持 ${claim.evidence_ids.length}
        · 反证 ${claim.counter_evidence_ids.length}
      </p>
      ${claim.verifier_notes ? (/^\s*[\[{]/.test(claim.verifier_notes) ? `<details class="claim-checks"><summary class="small muted">校验明细</summary><pre class="event-payload small">${esc(claim.verifier_notes)}</pre></details>` : `<p class="small">${esc(claim.verifier_notes)}</p>`) : ""}
      <div class="button-row">
        <button type="button" data-verify-claim="${esc(claim.claim_id)}">${claim.verified_at ? "重新验证" : "验证 claim"}</button>
        ${verified}
      </div>
    </article>
  `;
}

function evidenceCard(evidence) {
  const entities = Array.isArray(evidence.entity_refs) ? evidence.entity_refs : [];
  return `
    <details class="evidence-card">
      <summary>
        <span>${esc(evidence.summary || evidence.evidence_id)}</span>
        <span class="badge">${esc(evidence.source_type)} / ${esc(evidence.trust)}</span>
      </summary>
      <p class="small muted">${esc(evidence.source_group)} · 观察时间 ${formatDate(evidence.observed_at)}</p>
      <div class="small mono hash">${esc(evidence.content_hash)}</div>
      <div class="small muted">evidence_id: ${esc(evidence.evidence_id)}</div>
      ${entities.length ? `<div class="small muted">实体：${entities.map((entity) => `<span class="mono">${esc(entity)}</span>`).join(", ")}</div>` : ""}
    </details>
  `;
}

function actionCard(action, caseData) {
  const target = action.target || {};
  const approved = action.status === "approved";
  const pending = action.status === "pending_approval";
  const rollbackable = ["executed", "failed"].includes(action.status) && action.rollback_plan;
  const approval = action.approval
    ? `
      <p class="small muted">
        审批：${esc(action.approval.decision)} · 审批人 ${esc(String(action.approval.approver || "").startsWith("policy:") ? "策略自动批准（高置信度）" : action.approval.approver)}
        ${action.approval.expires_at ? ` · 过期时间 ${formatTime(action.approval.expires_at)}` : ""}
      </p>
    `
    : "";
  return `
    <article class="action-card">
      <div class="card-top">
        <div>
          <div class="card-title">${esc(action.action_type)}</div>
          <div class="small mono">${esc(action.action_id)}</div>
        </div>
        <div>${riskBadge(action.risk_tier)} ${statusBadge(action.status)}</div>
      </div>
      <p class="small muted">
        目标 <span class="mono">${esc(target.type || "?")}:${esc(target.value || "?")}</span>
        · 申请人 ${esc(action.requested_by)}
      </p>
      <div class="small muted">快照 <span class="mono hash">${esc(shortHash(action.evidence_snapshot_hash, 22))}</span></div>
      ${approval}
      ${action.error ? `<p class="small error-text">${esc(action.error)}</p>` : ""}
      ${action.rollback_plan ? `<details class="small"><summary>回滚计划</summary><pre class="event-payload">${esc(JSON.stringify(action.rollback_plan, null, 2))}</pre></details>` : ""}
      <div class="button-row">
        ${approved ? `<button type="button" class="primary" data-execute-action="${esc(action.action_id)}">执行（模拟）</button>` : ""}
        ${approved ? `<button type="button" data-dry-run-action="${esc(action.action_id)}">试运行</button>` : ""}
        ${pending ? `<a class="button-link" href="#/approvals">前往审批台</a>` : ""}
      </div>
      ${rollbackable ? `
        <details>
          <summary class="small">回滚动作</summary>
          <form class="inline-form" data-rollback-form="${esc(action.action_id)}">
            <div class="field wide">
              <label>回滚原因</label>
              <input name="reason" required maxlength="2000" placeholder="为什么需要回滚">
            </div>
            <button type="submit" class="danger">回滚</button>
          </form>
        </details>
      ` : ""}
    </article>
  `;
}

function proposePanel(caseData, claims, graph) {
  const supported = claims.filter((claim) => claim.status === "supported");
  const claimOptions = supported.length
    ? supported
        .map((claim, index) => {
          const confidence = Math.round(Number(claim.confidence || 0) * 100);
          return `<option value="${esc(claim.claim_id)}"${index === 0 ? " selected" : ""}>${esc(claim.text.slice(0, 70))} · ${confidence}%</option>`;
        })
        .join("")
    : '<option value="">没有 status=supported 的 claim</option>';
  const nodes = Array.isArray(graph && graph.nodes) ? graph.nodes : [];
  const entities = nodes.filter((node) => node.type === "entity");
  const seen = new Set();
  const targetValues = [];
  for (const node of entities) {
    const props = node.properties || {};
    const type = props.type || "other";
    const value = props.value || node.label;
    const key = `${type}:${value}`;
    if (value && !seen.has(key)) {
      seen.add(key);
      targetValues.push(`<option value="${esc(value)}">${esc(type)}</option>`);
    }
  }
  const initial = ACTION_PRESETS.isolate_host;
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>提议动作</h2>
        <span class="meta">仅 supported claim · L2 审批 / L3 策略阻断</span>
      </div>
      ${supported.length ? "" : `
        <p class="notice">
          当前没有状态为 supported 的 claim，无法提议动作。请先在
          <a href="#/cases/${encodePath(caseData.case_id)}">调查视图</a>完成 claim 验证。
        </p>
      `}
      <form id="propose-form">
        <fieldset class="form-grid"${supported.length ? "" : " disabled"}>
          <div class="field wide">
            <label for="propose-claim">依据 claim（仅 supported）</label>
            <select id="propose-claim" name="claim_id" required>${claimOptions}</select>
          </div>
          <div class="field">
            <label for="propose-action-type">动作类型</label>
            <input id="propose-action-type" name="action_type" list="action-type-options" value="isolate_host" required maxlength="128" spellcheck="false" autocomplete="off">
            <datalist id="action-type-options">${ACTION_TYPES.map((value) => `<option value="${value}"></option>`).join("")}</datalist>
          </div>
          <div class="field">
            <label for="propose-risk">风险级别</label>
            <select id="propose-risk" name="risk_tier" data-auto="1">${RISK_OPTIONS.map((value) => `<option value="${value}"${value === initial.risk ? " selected" : ""}>${value}</option>`).join("")}</select>
            <span class="field-hint" id="risk-hint">预设 ${initial.risk} / ${initial.target}；手动选择的更高风险会保留。</span>
          </div>
          <div class="field">
            <label for="propose-target-type">目标类型</label>
            <select id="propose-target-type" name="target_type">${TARGET_TYPES.map((value) => `<option value="${value}"${value === initial.target ? " selected" : ""}>${value}</option>`).join("")}</select>
          </div>
          <div class="field">
            <label for="propose-target-value">目标值</label>
            <input id="propose-target-value" name="target_value" list="target-value-options" required maxlength="512" placeholder="host / user / ip">
            <datalist id="target-value-options">${targetValues.join("")}</datalist>
          </div>
          <div class="field wide">
            <label for="propose-params">参数 JSON</label>
            <textarea id="propose-params" name="params" spellcheck="false">{}</textarea>
          </div>
          <div class="field wide">
            <label for="propose-rollback">回滚计划 JSON（策略必需）</label>
            <textarea id="propose-rollback" name="rollback_plan" required spellcheck="false">{"action": "restore_previous_state"}</textarea>
          </div>
          <div class="form-actions wide">
            <button type="submit" class="primary">提议动作</button>
          </div>
        </fieldset>
      </form>
    </section>
  `;
}

function closePanel(caseData) {
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>关闭案件</h2>
        <span class="meta">version ${esc(caseData.state_version)}</span>
      </div>
      <form class="form-grid" id="close-case-form">
        <div class="field">
          <label for="close-resolution">结论</label>
          <select id="close-resolution" name="resolution" required>
            ${RESOLUTION_OPTIONS.map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}
          </select>
        </div>
        <div class="field wide">
          <label for="close-reason">关闭原因</label>
          <textarea id="close-reason" name="reason" required maxlength="4000"></textarea>
        </div>
        <div class="form-actions wide">
          <button type="submit" class="danger">关闭案件</button>
        </div>
      </form>
    </section>
  `;
}

function closedPanel(caseData) {
  return `
    <section class="surface">
      <div class="surface-head">
        <h2>案件已关闭</h2>
        ${statusBadge(caseData.status)}
      </div>
      <p class="small">结论：<span class="mono">${esc(caseData.resolution || "—")}</span></p>
      <p class="small">关闭时间：${formatDate(caseData.closed_at)}</p>
      <p class="small muted">状态版本：${esc(caseData.state_version)}</p>
    </section>
  `;
}

function renderGraph(graph) {
  const nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph.edges) ? graph.edges : [];
  const lanes = {
    case: { x: 20, width: 160 },
    action: { x: 230, width: 155 },
    claim: { x: 440, width: 180 },
    evidence: { x: 680, width: 175 },
    entity: { x: 915, width: 150 },
  };
  const order = ["case", "action", "claim", "evidence", "entity"];
  const typeLabels = { case: "案件", action: "动作", claim: "判断", evidence: "证据", entity: "实体" };
  const grouped = new Map(order.map((type) => [type, []]));
  for (const node of nodes) {
    const type = grouped.has(node.type) ? node.type : "entity";
    grouped.get(type).push(node);
  }
  for (const list of grouped.values()) {
    list.sort((a, b) => String(a.label || a.id).localeCompare(String(b.label || b.id), "zh-CN"));
  }
  const maxRows = Math.max(1, ...Array.from(grouped.values(), (list) => list.length));
  const top = 42;
  const rowHeight = 64;
  const height = Math.max(220, top + maxRows * rowHeight + 16);
  const width = 1080;
  const positions = new Map();

  for (const type of order) {
    const list = grouped.get(type);
    const lane = lanes[type];
    const offset = (maxRows - list.length) * (rowHeight / 2);
    list.forEach((node, index) => {
      positions.set(node.id, {
        x: lane.x,
        y: top + offset + index * rowHeight,
        width: lane.width,
        height: 42,
        type,
      });
    });
  }

  const edgeMarkup = edges
    .map((edge) => {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      if (!source || !target) return "";
      const sx = source.x + source.width;
      const sy = source.y + source.height / 2;
      const tx = target.x;
      const ty = target.y + target.height / 2;
      const direction = tx >= sx ? 1 : -1;
      const control = Math.max(45, Math.abs(tx - sx) * 0.42);
      const d = `M ${sx} ${sy} C ${sx + direction * control} ${sy}, ${tx - direction * control} ${ty}, ${tx} ${ty}`;
      const edgeType = String(edge.type || "related").replace(/[^a-zA-Z0-9_-]/g, "") || "related";
      return `<path class="graph-edge ${edgeType}" d="${d}" marker-end="url(#graph-arrow)"><title>${esc(edge.type)}</title></path>`;
    })
    .join("");

  const nodeMarkup = nodes
    .map((node) => {
      const position = positions.get(node.id);
      if (!position) return "";
      const type = position.type;
      const label = String(node.label || node.id);
      const shown = label.length > 24 ? `${label.slice(0, 23)}…` : label;
      return `
        <g class="graph-node type-${type}" data-node-id="${esc(node.id)}" tabindex="0" role="button" aria-label="${esc(type)}: ${esc(label)}">
          <title>${esc(type)}: ${esc(label)}</title>
          <rect x="${position.x}" y="${position.y}" width="${position.width}" height="${position.height}" rx="3"></rect>
          <text x="${position.x + 9}" y="${position.y + 16}">
            <tspan class="graph-type">${esc(typeLabels[type] || type)}</tspan>
            <tspan x="${position.x + 9}" y="${position.y + 31}">${esc(shown)}</tspan>
          </text>
        </g>
      `;
    })
    .join("");

  return `
    <div class="graph-wrap">
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="案件证据图">
        <defs>
          <marker id="graph-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
            <path class="graph-arrow-head" d="M0,0 L7,3.5 L0,7 z"></path>
          </marker>
        </defs>
        <g class="graph-edges">${edgeMarkup}</g>
        <g class="graph-nodes">${nodeMarkup}</g>
      </svg>
    </div>
    <div class="legend">
      <span><i class="swatch-case" aria-hidden="true"></i>案件</span>
      <span><i class="swatch-evidence" aria-hidden="true"></i>证据</span>
      <span><i class="swatch-claim" aria-hidden="true"></i>判断</span>
      <span><i class="swatch-action" aria-hidden="true"></i>动作</span>
      <span><i class="swatch-entity" aria-hidden="true"></i>实体</span>
    </div>
  `;
}

function wireWorkspace(caseData, report, graph, token, mode) {
  const refresh = $("[data-refresh-workspace]");
  if (refresh) refresh.addEventListener("click", () => renderWorkspaceView(caseData.case_id, mode));

  for (const button of $all("[data-verify-claim]")) {
    button.addEventListener("click", async () => {
      const claimId = button.dataset.verifyClaim;
      const done = setBusy(button, "验证中…");
      try {
        const claim = await api(
          `/v1/cases/${encodePath(caseData.case_id)}/claims/${encodePath(claimId)}/verify`,
          { method: "POST" },
        );
        toast(`claim 已更新：${statusLabel(claim.status)}`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-execute-action]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.executeAction;
      const done = setBusy(button, "执行中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
          method: "POST",
          body: { dry_run: false },
        });
        toast(`动作 ${statusLabel(result.status)}（模拟执行）`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-dry-run-action]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.dryRunAction;
      const done = setBusy(button, "检查中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
          method: "POST",
          body: { dry_run: true },
        });
        toast(`dry run 通过：${result.action_type} ${result.risk_tier}`);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const form of $all("[data-rollback-form]")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const actionId = form.dataset.rollbackForm;
      const data = new FormData(form);
      const reason = String(data.get("reason") || "").trim();
      if (!reason) {
        showError(new Error("回滚原因不能为空"));
        return;
      }
      const button = form.querySelector("button[type=submit]");
      const done = setBusy(button, "回滚中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/rollback`, {
          method: "POST",
          headers: { "Idempotency-Key": newIdempotencyKey("rollback") },
          body: { reason },
        });
        toast(`动作已 ${statusLabel(result.status)}`);
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const actionTypeInput = $("#propose-action-type");
  const riskSelect = $("#propose-risk");
  const targetTypeSelect = $("#propose-target-type");
  const riskHint = $("#risk-hint");
  if (actionTypeInput && riskSelect && targetTypeSelect) {
    const applyPreset = () => {
      const preset = ACTION_PRESETS[actionTypeInput.value.trim()];
      if (!preset) {
        if (riskHint) riskHint.textContent = "自定义动作类型，未匹配预设。";
        return;
      }
      targetTypeSelect.value = preset.target;
      const auto = riskSelect.dataset.auto === "1";
      if (auto || riskRank(riskSelect.value) < riskRank(preset.risk)) {
        riskSelect.value = preset.risk;
        riskSelect.dataset.auto = "1";
        if (riskHint) riskHint.textContent = `预设 ${preset.risk} / ${preset.target}；手动选择的更高风险会保留。`;
      } else if (riskHint) {
        riskHint.textContent = `已保留更高风险级别 ${riskSelect.value}，未自动下调。`;
      }
    };
    actionTypeInput.addEventListener("input", applyPreset);
    actionTypeInput.addEventListener("change", applyPreset);
    riskSelect.addEventListener("change", () => {
      riskSelect.dataset.auto = "0";
      if (riskHint) riskHint.textContent = "手动选择风险级别；切换动作类型时保留更高等级。";
    });
  }

  const targetValue = $("#propose-target-value");
  const targetType = targetTypeSelect;
  if (targetValue && targetType) {
    targetValue.addEventListener("change", () => {
      const match = (graph.nodes || []).find(
        (node) =>
          node.type === "entity" &&
          (node.properties || {}).value === targetValue.value.trim(),
      );
      const inferred = match && (match.properties || {}).type;
      if (inferred && TARGET_TYPES.includes(inferred)) targetType.value = inferred;
    });
  }

  const proposeForm = $("#propose-form");
  if (proposeForm) {
    proposeForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(proposeForm);
      const button = proposeForm.querySelector("button[type=submit]");
      const done = setBusy(button, "提议中…");
      try {
        const body = {
          claim_id: String(data.get("claim_id") || ""),
          action_type: String(data.get("action_type") || "").trim(),
          risk_tier: String(data.get("risk_tier") || ""),
          target: {
            type: String(data.get("target_type") || "").trim(),
            value: String(data.get("target_value") || "").trim(),
          },
          params: parseObject(data.get("params"), "params"),
          rollback_plan: parseObject(data.get("rollback_plan"), "rollback_plan", true),
        };
        if (!body.claim_id) throw new Error("请选择依据 claim");
        if (!body.target.value) throw new Error("目标值不能为空");
        const result = await api(`/v1/cases/${encodePath(caseData.case_id)}/actions`, {
          method: "POST",
          headers: { "Idempotency-Key": newIdempotencyKey("propose") },
          body,
        });
        const autoContained =
          result.status === "executed" &&
          result.approval &&
          String(result.approval.approver || "").startsWith("policy:");
        const warning =
          result.status === "blocked_by_policy"
            ? "动作被策略阻断"
            : autoContained
              ? "高置信度：已自动批准并执行"
              : `动作 ${statusLabel(result.status)}`;
        toast(warning, result.status === "blocked_by_policy" ? "error" : "success");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const closeForm = $("#close-case-form");
  if (closeForm) {
    closeForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(closeForm);
      const button = closeForm.querySelector("button[type=submit]");
      const done = setBusy(button, "关闭中…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/close`, {
          method: "POST",
          body: {
            resolution: String(data.get("resolution") || ""),
            reason: String(data.get("reason") || "").trim(),
            expected_state_version: Number(caseData.state_version),
          },
        });
        toast("案件已关闭");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  wireCaseOps(caseData, token, mode);
  wireGraph(graph);
  wireAttackPath();
}

function wireAttackPath() {
  const panel = $(".attack-panel");
  if (!panel) return;
  const cards = $all(".attack-card", panel);
  if (!cards.length) return;

  const setOpen = (card, open) => {
    const detail = document.getElementById(card.getAttribute("aria-controls") || "");
    if (!detail) return;
    card.setAttribute("aria-expanded", open ? "true" : "false");
    const step = card.closest(".attack-step");
    if (step) step.classList.toggle("is-open", open);
    detail.hidden = !open;
  };

  for (const card of cards) {
    card.addEventListener("click", () => {
      const willOpen = card.getAttribute("aria-expanded") !== "true";
      for (const other of cards) {
        if (other !== card) setOpen(other, false);
      }
      setOpen(card, willOpen);
    });
  }

  panel.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const openCard = cards.find((card) => card.getAttribute("aria-expanded") === "true");
    if (!openCard) return;
    event.preventDefault();
    setOpen(openCard, false);
    openCard.focus();
  });
}

function wireCaseOps(caseData, token, mode) {
  loadCaseComments(caseData.case_id);

  const form = $("#case-ops-form");
  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      const tags = String(data.get("tags") || "")
        .split(",")
        .map((tag) => tag.trim())
        .filter(Boolean);
      const slaValue = String(data.get("sla_due_at") || "").trim();
      const body = {
        assignee: String(data.get("assignee") || "").trim() || null,
        sla_due_at: slaValue ? new Date(slaValue).toISOString() : null,
        tags,
      };
      const button = form.querySelector("button[type=submit]");
      const done = setBusy(button, "保存中…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}`, {
          method: "PATCH",
          body,
        });
        toast("案件运营信息已保存");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  const commentForm = $("#comment-form");
  if (commentForm) {
    commentForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const body = String(new FormData(commentForm).get("body") || "").trim();
      if (!body) {
        showError(new Error("评论不能为空"));
        return;
      }
      const button = commentForm.querySelector("button[type=submit]");
      const done = setBusy(button, "添加中…");
      try {
        await api(`/v1/cases/${encodePath(caseData.case_id)}/comments`, {
          method: "POST",
          body: { body },
        });
        toast("评论已添加");
        if (token === viewToken) await renderWorkspaceView(caseData.case_id, mode);
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
}

function wireGraph(graph) {
  const svg = $(".graph-wrap svg");
  const detail = $("#graph-detail");
  if (!svg || !detail) return;
  const nodes = new Map((graph.nodes || []).map((node) => [node.id, node]));
  const show = (nodeId) => {
    const node = nodes.get(nodeId);
    if (!node) return;
    for (const group of svg.querySelectorAll(".graph-node")) {
      group.classList.toggle("selected", group.dataset.nodeId === nodeId);
    }
    detail.innerHTML = `
      <strong>${esc(node.label || node.id)}</strong>
      <div>${esc(node.type)} · ${esc(node.id)}</div>
      <pre>${esc(JSON.stringify(node.properties || {}, null, 2))}</pre>
    `;
  };
  svg.addEventListener("click", (event) => {
    const group = event.target.closest(".graph-node");
    if (group) show(group.dataset.nodeId);
  });
  svg.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const group = event.target.closest(".graph-node");
    if (group) {
      event.preventDefault();
      show(group.dataset.nodeId);
    }
  });
  const caseNode = (graph.nodes || []).find((node) => node.type === "case");
  if (caseNode) show(caseNode.id);
}

/* ------------------------------------------------------------------ */
/* Approval console                                                    */
/* ------------------------------------------------------------------ */

async function renderApprovalsView() {
  const token = ++viewToken;
  app.innerHTML = `<p class="loading">正在加载审批队列...</p>`;
  try {
    const data = await api("/v1/cases?limit=100");
    if (token !== viewToken) return;
    const items = Array.isArray(data.items) ? data.items : [];
    const details = await Promise.all(
      items.map((item) => api(`/v1/cases/${encodePath(item.case_id)}`)),
    );
    if (token !== viewToken) return;
    const rows = [];
    for (const detail of details) {
      for (const action of detail.actions || []) {
        rows.push({ caseData: detail, action });
      }
    }
    approvalActionMap = new Map(rows.map((row) => [row.action.action_id, row]));
    const pending = rows.filter((row) => row.action.status === "pending_approval");
    const ready = rows.filter((row) => row.action.status === "approved");
    app.innerHTML = approvalsHtml(items.length, pending, ready);
    wireApprovals();
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = emptyState("审批队列加载失败。");
    showError(error);
  }
}

function approvalsHtml(caseCount, pending, ready) {
  return `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>审批台</h1>
          <p>L2 动作必须由不同于申请人的操作人审批，并与当前证据快照绑定。</p>
        </div>
        <button type="button" id="refresh-approvals">刷新</button>
      </div>
      <div class="identity-row">
        <span class="actor-chip">当前身份 <strong>${esc(getActor())}</strong></span>
        <span class="small muted">只能审批申请人以外的动作；相同 actor 的批准会被服务端拒绝。</span>
      </div>
      <div class="overview">
        <div class="overview-item"><span>覆盖案件</span><strong>${caseCount}</strong></div>
        <div class="overview-item"><span>待审批</span><strong class="warn">${pending.length}</strong></div>
        <div class="overview-item"><span>已批准待执行</span><strong class="ok">${ready.length}</strong></div>
      </div>
      <div class="approvals-layout">
        <div class="approvals-main">
          <section class="surface">
            <div class="surface-head">
              <h2>待审批动作</h2>
              <span class="meta">${pending.length} 个 · 优先处理</span>
            </div>
            ${pending.length ? pending.map((row) => approvalCard(row)).join("") : emptyState("当前没有待审批动作。")}
          </section>
          <section class="surface">
            <div class="surface-head">
              <h2>已批准待执行</h2>
              <span class="meta">${ready.length} 个</span>
            </div>
            ${ready.length ? readyTable(ready) : emptyState("当前没有已批准待执行动作。")}
          </section>
        </div>
        <aside class="approvals-side">
          <div class="rules-note">
            <h2>审批规则</h2>
            <p>操作人必须与申请人不同。</p>
            <p>批准的 evidence_snapshot_hash 必须等于案件当前快照。</p>
            <p>L2 审批在 30 分钟后过期；L3 与受保护目标由策略直接阻断。</p>
            <p>审批台不修改证据，只追加 approval 与审计事件。</p>
          </div>
        </aside>
      </div>
    </section>
  `;
}

function approvalCard({ caseData, action }) {
  const sameActor = getActor() === action.requested_by;
  const snapshot = action.evidence_snapshot_hash || "";
  return `
    <article class="approval-card" data-approval-card="${esc(action.action_id)}">
      <div class="card-top">
        <div>
          <div class="card-title">${esc(action.action_type)}</div>
          <a class="small mono" href="#/cases/${encodePath(caseData.case_id)}">${esc(caseData.title)}</a>
        </div>
        <div>${riskBadge(action.risk_tier)} ${statusBadge(action.status)}</div>
      </div>
      <p class="small muted">
        target <span class="mono">${esc(action.target?.type || "?")}:${esc(action.target?.value || "?")}</span>
      </p>
      <p class="small muted">申请人 <span class="mono">${esc(action.requested_by)}</span> · ${formatTime(action.created_at)}</p>
      <p class="small hash">快照 <span class="mono">${esc(snapshot)}</span></p>
      ${sameActor ? `<p class="small error-text">当前操作人与申请人相同，服务端会拒绝该审批。请先切换操作人。</p>` : ""}
      <form data-approval-form="${esc(action.action_id)}">
        <div class="field">
          <label>审批理由</label>
          <textarea name="reason" required maxlength="2000" placeholder="审批依据或拒绝原因"></textarea>
        </div>
        <div class="button-row">
          <button type="submit" class="primary" ${sameActor ? "disabled" : ""}>批准</button>
          <button type="button" class="danger" data-reject-action="${esc(action.action_id)}" ${sameActor ? "disabled" : ""}>拒绝</button>
        </div>
      </form>
    </article>
  `;
}

function readyTable(rows) {
  return `
    <div class="table-wrap">
      <table class="data-table">
        <thead><tr><th>动作</th><th>风险</th><th>案件</th><th>目标</th><th></th></tr></thead>
        <tbody>
          ${rows.map(({ caseData, action }) => `
            <tr>
              <td>${esc(action.action_type)}<span class="sub mono">${esc(shortId(action.action_id))}</span></td>
              <td>${riskBadge(action.risk_tier)}</td>
              <td><a href="#/cases/${encodePath(caseData.case_id)}">${esc(caseData.title)}</a></td>
              <td class="mono">${esc(action.target?.type || "?")}:${esc(action.target?.value || "?")}</td>
              <td><button type="button" data-ready-execute="${esc(action.action_id)}">执行</button></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function wireApprovals() {
  const refresh = $("#refresh-approvals");
  if (refresh) refresh.addEventListener("click", () => renderApprovalsView());

  for (const form of $all("[data-approval-form]")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const actionId = form.dataset.approvalForm;
      const reason = String(new FormData(form).get("reason") || "").trim();
      if (!reason) {
        showError(new Error("审批理由不能为空"));
        return;
      }
      const button = form.querySelector("button[type=submit]");
      const done = setBusy(button, "批准中…");
      try {
        await decideAction(actionId, "approved", reason);
        toast("审批已记录");
        await renderApprovalsView();
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-reject-action]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.rejectAction;
      const form = button.closest("form");
      if (!form || !form.reportValidity()) return;
      const reason = String(new FormData(form).get("reason") || "").trim();
      if (!reason) {
        showError(new Error("拒绝理由不能为空"));
        return;
      }
      const done = setBusy(button, "拒绝中…");
      try {
        await decideAction(actionId, "rejected", reason);
        toast("已拒绝动作");
        await renderApprovalsView();
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }

  for (const button of $all("[data-ready-execute]")) {
    button.addEventListener("click", async () => {
      const actionId = button.dataset.readyExecute;
      const done = setBusy(button, "执行中…");
      try {
        const result = await api(`/v1/actions/${encodePath(actionId)}/execute`, {
          method: "POST",
          body: { dry_run: false },
        });
        toast(`动作 ${statusLabel(result.status)}（模拟执行）`);
        await renderApprovalsView();
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
}

async function decideAction(actionId, decision, reason) {
  const row = approvalActionMap.get(actionId);
  if (!row) throw new Error("审批动作已变化，请刷新后重试");
  const snapshot = row.action.evidence_snapshot_hash;
  if (!snapshot) throw new Error("动作缺少 evidence snapshot");
  return api(`/v1/actions/${encodePath(actionId)}/approve`, {
    method: "POST",
    body: { decision, reason, evidence_snapshot_hash: snapshot },
  });
}

/* ------------------------------------------------------------------ */
/* Audit and report                                                    */
/* ------------------------------------------------------------------ */

async function renderAuditView(caseId) {
  const token = ++viewToken;
  auditFilter = "key";
  auditSearch = "";
  app.innerHTML = `<p class="loading">正在加载审计与报告...</p>`;
  try {
    const data = await api("/v1/cases?limit=100");
    if (token !== viewToken) return;
    const items = Array.isArray(data.items) ? data.items : [];
    if (!items.length) {
      app.innerHTML = emptyState("没有可审计的案件。");
      return;
    }
    const selected = items.find((item) => item.case_id === caseId) || items[0];
    if (!caseId) {
      window.history.replaceState(null, "", `#/audit/${encodePath(selected.case_id)}`);
    }
    const base = `/v1/cases/${encodePath(selected.case_id)}`;
    const [audit, verify, report] = await Promise.all([
      api(`${base}/audit`),
      api(`${base}/audit/verify`),
      api(`${base}/report`),
    ]);
    if (token !== viewToken) return;
    const events = Array.isArray(audit.items) ? audit.items : [];
    app.innerHTML = auditHtml(items, selected, audit, verify, report);
    wireAudit(selected, events);
  } catch (error) {
    if (token !== viewToken) return;
    app.innerHTML = emptyState("审计与报告加载失败。");
    showError(error);
  }
}

function auditHtml(cases, selected, audit, verify, report) {
  const events = Array.isArray(audit.items) ? audit.items : [];
  const caseData = report.case;
  const valid = Boolean(verify.valid);
  return `
    <section class="page">
      <div class="page-head">
        <div>
          <h1>审计与报告</h1>
          <p>哈希链只追加；报告由服务端实时生成。</p>
        </div>
        <button type="button" id="refresh-audit">刷新</button>
      </div>
      <nav class="case-tabs" aria-label="案件视图">
        <a href="#/cases/${encodePath(selected.case_id)}">调查</a>
        <a href="#/cases/${encodePath(selected.case_id)}/response">响应</a>
        <a href="#/audit/${encodePath(selected.case_id)}" aria-current="page">审计与报告</a>
      </nav>
      <div class="toolbar">
        <div class="field wide">
          <label for="audit-case">案件</label>
          <select id="audit-case">
            ${cases.map((item) => `<option value="${esc(item.case_id)}"${item.case_id === selected.case_id ? " selected" : ""}>${esc(item.title)} · ${esc(statusLabel(item.status))}</option>`).join("")}
          </select>
        </div>
        <button type="button" id="download-json">下载 JSON</button>
        <button type="button" id="download-markdown">下载 Markdown</button>
        <button type="button" id="copy-head">复制 head hash</button>
      </div>
      <div class="overview">
        <div class="overview-item"><span>审计事件</span><strong>${events.length}</strong></div>
        <div class="overview-item"><span>链校验</span><strong class="${valid ? "ok" : "alert"}">${valid ? "有效" : "异常"}</strong></div>
        <div class="overview-item"><span>判断</span><strong>${(report.claims || []).length}</strong></div>
        <div class="overview-item"><span>动作</span><strong>${(report.actions || []).length}</strong></div>
        <div class="overview-item"><span>证据</span><strong>${(report.evidence || []).length}</strong></div>
      </div>
      <section class="surface">
        <div class="surface-head">
          <h2>${esc(caseData.title)}</h2>
          <span class="meta">${statusBadge(caseData.status)} ${severityBadge(caseData.severity)}</span>
        </div>
        <div class="meta-row">
          <a href="#/cases/${encodePath(caseData.case_id)}">返回案件</a>
          <span class="mono">${esc(caseData.case_id)}</span>
          <span>版本 ${esc(caseData.state_version)}</span>
          <span>head <span class="mono hash">${esc(verify.head_hash)}</span></span>
          ${!valid && verify.first_broken_seq ? `<span class="error-text">first broken seq: ${esc(verify.first_broken_seq)}</span>` : ""}
        </div>
        <p class="small muted">checked ${formatDate(verify.checked_at)} · report ${esc(report.version)} · generated ${formatDate(report.generated_at)}</p>
      </section>
      <section class="surface audit-events-surface">
        <div class="surface-head">
          <h2>审计事件</h2>
          <span class="meta">${events.length} 条 · ${valid ? "链完整" : "存在断点"}</span>
        </div>
        ${events.length ? `<div class="audit-event-controls" role="group" aria-label="审计事件筛选">
          <div class="audit-filter-group">
            <button type="button" class="audit-filter" data-audit-filter="key">重点事件 <span>${auditEventCounts(events).focus}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="all">全部 <span>${events.length}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="risk">风险/失败 <span>${auditEventCounts(events).risk}</span></button>
            <button type="button" class="audit-filter" data-audit-filter="bulk">批量接入 <span>${auditEventCounts(events).bulk}</span></button>
          </div>
          <label class="audit-search"><span class="sr-only">搜索审计事件</span><input id="audit-search" type="search" placeholder="搜索事件、操作人、原始数据" value="${esc(auditSearch)}"></label>
        </div>
        <p class="audit-filter-note" id="audit-filter-note"></p>
        <div id="audit-event-list">${auditEventsTable(events)}</div>` : emptyState("该案件还没有审计事件。")}
      </section>
      <div class="audit-report-stack">
        <section class="surface">
          <div class="surface-head">
            <h2>报告预览</h2>
            <span class="meta">JSON</span>
          </div>
          <details>
            <summary class="small">展开完整 JSON 报告</summary>
            <pre class="report-preview">${esc(JSON.stringify(report, null, 2))}</pre>
          </details>
        </section>
        <section class="surface">
          <div class="surface-head">
            <h2>Markdown</h2>
            <button type="button" id="load-markdown" class="ghost">加载</button>
          </div>
          <pre class="report-preview" id="markdown-preview">点击“加载”生成 Markdown 预览。</pre>
        </section>
      </div>
    </section>
  `;
}

const AUDIT_EVENT_LABELS = {
  "case.created": "案件创建",
  "alert.ingested": "告警接入",
  "evidence.added": "证据入库",
  "claim.created": "Claim 创建",
  "claim.verified": "Claim 验证",
  "case.evidence_snapshot_updated": "证据快照更新",
  "case.status_changed": "状态变更",
  "case.closed": "案件关闭",
  "action.proposed": "处置提议",
  "approval.recorded": "审批记录",
  "action.executed": "动作执行",
  "action.rolled_back": "动作回滚",
  "policy.denied": "策略拒绝",
};

function auditEventImportance(event) {
  const type = String(event.event_type || "");
  const payload = event.payload && typeof event.payload === "object" ? event.payload : {};
  const status = String(payload.status || payload.decision || "").toLowerCase();
  if (type === "alert.ingested" || type === "evidence.added") return "bulk";
  if (type === "policy.denied" || type === "action.rolled_back" || /fail|denied|blocked|error/.test(status)) return "risk";
  if (/^(action\.|approval\.)/.test(type) || type === "claim.verified" || type === "case.closed" || type === "case.status_changed") return "key";
  return "normal";
}

function auditEventCounts(events) {
  const counts = { key: 0, risk: 0, bulk: 0, normal: 0 };
  for (const event of events) counts[auditEventImportance(event)] += 1;
  return { ...counts, focus: counts.key + counts.normal };
}

function auditEventSummary(event) {
  const p = event.payload && typeof event.payload === "object" ? event.payload : {};
  const type = event.event_type;
  if (type === "alert.ingested") return `${p.source || "数据源"} · ${statusLabel(p.severity) || p.severity || "未知级别"} · ${p.source_type || "alert"}`;
  if (type === "evidence.added") return `${p.source_group || "evidence"} 证据 · ${p.evidence_id ? shortId(p.evidence_id) : "已入库"}`;
  if (type === "case.created") return `Scenario ${p.scenario_id || "—"}`;
  if (type === "claim.created") return `${p.claim_key || p.claim_id || "Claim"} · ${p.claim_type || "observation"} · ${Number(p.links || 0)} 个证据链接`;
  if (type === "claim.verified") {
    const checks = p.checks && typeof p.checks === "object" ? Object.values(p.checks) : [];
    return `${statusLabel(p.status) || p.status || "已验证"} · ${checks.filter(Boolean).length}/${checks.length || 0} 项检查通过`;
  }
  if (type === "case.evidence_snapshot_updated") return `${Number(p.evidence_count || 0)} 条证据 · ${shortHash(p.evidence_snapshot_hash, 12)}`;
  if (type === "case.status_changed") return `${statusLabel(p.from) || p.from || "—"} → ${statusLabel(p.to) || p.to || "—"}${p.reason ? ` · ${p.reason}` : ""}`;
  if (type === "case.closed") return `${p.resolution || "已关闭"}${p.reason ? ` · ${p.reason}` : ""}`;
  if (type === "action.proposed") {
    const policyText =
      typeof p.policy === "object" && p.policy
        ? p.policy.reason || (p.policy.allow ? "策略通过" : "策略拒绝")
        : p.policy || "policy";
    return `${p.action_type || "动作"} · ${p.risk_tier || "L?"} · ${policyText} · ${statusLabel(p.status) || p.status || "已提议"}`;
  }
  if (type === "approval.recorded") return `${statusLabel(p.decision) || p.decision || "审批"} · ${event.actor || "—"}`;
  if (type === "action.executed") return `${p.action_type || "动作"} · ${p.risk_tier || "L?"} · ${p.simulated ? "模拟执行" : "已执行"}`;
  if (type === "action.rolled_back") return `已回滚${p.reason ? ` · ${p.reason}` : ""}`;
  if (type === "policy.denied") return `${p.operation || "动作"} · ${p.reason || "拒绝执行"}`;
  const entries = Object.entries(p).slice(0, 3).map(([k, v]) => `${k}=${String(v)}`);
  return entries.length ? entries.join(" · ") : "无附加摘要";
}

function auditEventSearchText(event) {
  return `${event.event_seq} ${event.event_type} ${AUDIT_EVENT_LABELS[event.event_type] || ""} ${event.actor || ""} ${auditEventSummary(event)} ${JSON.stringify(event.payload || {})}`.toLowerCase();
}

function auditEventMatches(event) {
  const importance = auditEventImportance(event);
  if (auditFilter === "key" && importance === "bulk") return false;
  if (auditFilter === "risk" && importance !== "risk") return false;
  if (auditFilter === "bulk" && importance !== "bulk") return false;
  const query = auditSearch.trim().toLowerCase();
  return !query || auditEventSearchText(event).includes(query);
}

function auditEventsTable(events) {
  const visible = events.filter(auditEventMatches);
  if (!visible.length) return emptyState("当前筛选没有匹配的审计事件。");
  return `<div class="table-wrap audit-events-wrap">
    <table class="data-table audit-events-table">
      <thead><tr><th>序号</th><th>事件</th><th>判断 / 原始数据</th><th>操作人</th><th>时间</th></tr></thead>
      <tbody>${visible.map((event) => {
        const importance = auditEventImportance(event);
        const label = AUDIT_EVENT_LABELS[event.event_type] || event.event_type;
        return `<tr data-importance="${importance}">
          <td class="mono">${esc(event.event_seq)}</td>
          <td><strong class="event-name">${esc(label)}</strong><span class="sub mono">${esc(event.event_type)}</span><span class="sub mono hash">${esc(shortHash(event.event_hash, 14))}</span></td>
          <td><span class="event-importance" data-importance="${importance}">${importance === "risk" ? "风险" : importance === "key" ? "关键" : importance === "bulk" ? "批量" : "常规"}</span><span class="event-summary">${esc(auditEventSummary(event))}</span><details><summary class="small">查看原始 payload</summary><pre class="event-payload">${esc(JSON.stringify(event.payload, null, 2))}</pre></details></td>
          <td class="mono event-actor">${esc(event.actor)}</td>
          <td class="num" title="${esc(event.occurred_at)}">${formatTime(event.occurred_at)}</td>
        </tr>`;
      }).join("")}</tbody>
    </table>
  </div>`;
}

function auditFilterNote(events) {
  const counts = auditEventCounts(events);
  const query = auditSearch.trim();
  if (query) return `搜索“${query}” · ${events.filter(auditEventMatches).length} 条匹配`;
  if (auditFilter === "all") return `显示全部 ${events.length} 条审计事件；默认视图会折叠批量接入事件。`;
  if (auditFilter === "risk") return `${counts.risk} 条风险或失败事件，优先检查拒绝、回滚和异常状态。`;
  if (auditFilter === "bulk") return `${counts.bulk} 条批量接入事件，用于核对数据完整性，通常不是人工处置重点。`;
  return `默认只显示 ${counts.focus} 条重点事件；已折叠 ${counts.bulk} 条批量告警/证据接入事件。`;
}

function renderAuditEventList(events) {
  const list = $("#audit-event-list");
  if (list) list.innerHTML = auditEventsTable(events);
  const note = $("#audit-filter-note");
  if (note) note.textContent = auditFilterNote(events);
  document.querySelectorAll("[data-audit-filter]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.auditFilter === auditFilter));
  });
}

function wireAudit(selected, events = []) {
  const refresh = $("#refresh-audit");
  if (refresh) refresh.addEventListener("click", () => renderAuditView(selected.case_id));

  document.querySelectorAll("[data-audit-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      auditFilter = button.dataset.auditFilter || "key";
      renderAuditEventList(events);
    });
  });
  const search = $("#audit-search");
  if (search) {
    search.addEventListener("input", () => {
      auditSearch = search.value;
      renderAuditEventList(events);
    });
  }
  if (events.length) renderAuditEventList(events);

  const select = $("#audit-case");
  if (select) {
    select.addEventListener("change", () => {
      window.location.hash = `#/audit/${encodePath(select.value)}`;
    });
  }

  const downloadJson = $("#download-json");
  if (downloadJson) {
    downloadJson.addEventListener("click", () => downloadReport(selected.case_id, "json"));
  }
  const downloadMarkdown = $("#download-markdown");
  if (downloadMarkdown) {
    downloadMarkdown.addEventListener("click", () => downloadReport(selected.case_id, "markdown"));
  }

  const copyHead = $("#copy-head");
  if (copyHead) {
    copyHead.addEventListener("click", async () => {
      try {
        const verify = await api(`/v1/cases/${encodePath(selected.case_id)}/audit/verify`);
        await copyText(verify.head_hash);
        toast("head hash 已复制");
      } catch (error) {
        showError(error);
      }
    });
  }

  const loadMarkdown = $("#load-markdown");
  if (loadMarkdown) {
    loadMarkdown.addEventListener("click", async () => {
      const done = setBusy(loadMarkdown, "生成中…");
      try {
        const markdown = await apiText(`/v1/cases/${encodePath(selected.case_id)}/report?format=markdown`);
        const preview = $("#markdown-preview");
        if (preview) preview.textContent = markdown;
      } catch (error) {
        showError(error);
      } finally {
        done();
      }
    });
  }
}

async function downloadReport(caseId, format) {
  try {
    const headers = new Headers();
    applySessionHeaders(headers);
    const response = await fetch(
      `/v1/cases/${encodePath(caseId)}/report?format=${format}`,
      { headers, credentials: "same-origin" },
    );
    if (!response.ok) {
      const text = await response.text();
      throw new ApiError(`报告下载失败：HTTP ${response.status}`, {
        status: response.status,
        details: text ? { body: text.slice(0, 200) } : null,
      });
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `case-${caseId}.${format === "markdown" ? "md" : "json"}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("报告已开始下载");
  } catch (error) {
    showError(error);
  }
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  document.execCommand("copy");
  area.remove();
}

/* ------------------------------------------------------------------ */
/* Dashboard                                                           */
/* ------------------------------------------------------------------ */

const DASHBOARD_INTERVAL_MS = 5000;
const DASHBOARD_MAX_CASES = 200;
const DASHBOARD_PAGE_SIZE = 100;
const DASHBOARD_FEED_LIMIT = 8;

let dashboardTimer = null;
let dashboardSignature = "";
let dashboardHasError = false;
let dashboardBusy = false;

function stopDashboardPolling() {
  if (dashboardTimer !== null) {
    window.clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
  dashboardSignature = "";
  dashboardHasError = false;
  dashboardBusy = false;
}

function dashboardShellHtml() {
  return `
    <section class="page dashboard">
      <div class="page-head dash-head">
        <div>
          <h1>看板</h1>
          <p>系统状态、案件分布与最近动态，每 5 秒自动刷新。</p>
        </div>
        <div class="dash-live">
          <span class="status-light" id="dash-health" data-state="unknown" role="status" aria-live="polite">
            <span class="status-dot" aria-hidden="true"></span>
            <span id="dash-health-text">检查中</span>
          </span>
          <span class="dash-refresh">刷新于 <span id="dash-refresh-time">—</span></span>
        </div>
      </div>
      <div id="dash-body"><p class="loading">正在加载运营数据...</p></div>
    </section>
  `;
}

async function fetchDashboardCases() {
  const items = [];
  let cursor = "";
  while (items.length < DASHBOARD_MAX_CASES) {
    const limit = Math.min(DASHBOARD_PAGE_SIZE, DASHBOARD_MAX_CASES - items.length);
    const query = new URLSearchParams({ limit: String(limit) });
    if (cursor) query.set("cursor", cursor);
    const data = await api(`/v1/cases?${query.toString()}`);
    const page = Array.isArray(data.items) ? data.items : [];
    if (!page.length) break;
    items.push(...page);
    cursor = String(data.next_cursor || "");
    if (!cursor) break;
  }
  return items;
}

function dashboardCounts(items) {
  const counts = { total: items.length, pending: 0, high: 0, human: 0, closed: 0 };
  for (const item of items) {
    if (item.severity === "critical" || item.severity === "high") counts.high += 1;
    if (item.status === "awaiting_approval") counts.pending += 1;
    if (item.status === "needs_human") counts.human += 1;
    if (item.status === "closed") counts.closed += 1;
  }
  return counts;
}

function dashboardGroups(items, keyFor, order = []) {
  const counts = new Map();
  for (const item of items) {
    const key = keyFor(item) || "";
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  const keys = order.filter((key) => counts.has(key));
  for (const key of counts.keys()) {
    if (!keys.includes(key)) keys.push(key);
  }
  const total = items.length || 1;
  return keys.map((key) => {
    const count = counts.get(key) || 0;
    return { key, count, percent: Math.round((count / total) * 100) };
  });
}

function statusBarTone(status) {
  if (status === "needs_human") return "danger";
  if (status === "awaiting_approval") return "warn";
  if (status === "closed") return "success";
  return "accent";
}

function severityBarTone(severity) {
  if (severity === "critical") return "danger";
  if (severity === "high") return "warn";
  if (severity === "medium") return "accent";
  return "muted";
}

function statCardHtml(label, value, hint, tone = "") {
  return `<div class="stat-card${tone ? ` stat-${tone}` : ""}">
    <span class="stat-label">${esc(label)}</span>
    <strong class="stat-value">${esc(String(value))}</strong>
    <span class="stat-hint">${esc(hint)}</span>
  </div>`;
}

function heroStatHtml(label, value, hint) {
  return `<div class="stat-card stat-hero">
    <span class="stat-label">${esc(label)}</span>
    <strong class="stat-value">${esc(String(value))}</strong>
    <span class="stat-hint">${esc(hint)}</span>
  </div>`;
}

function barListHtml(rows, labelFor, toneFor) {
  if (!rows.length) return emptyState("暂无数据");
  return `<div class="bar-list">${rows
    .map((row, index) => {
      const scale = Math.max(0, Math.min(100, Number(row.percent) || 0)) / 100;
      return `
    <div class="bar-row" data-tone="${esc(toneFor(row, index))}">
      <span class="bar-label" title="${esc(labelFor(row))}">${esc(labelFor(row))}</span>
      <span class="bar-track"><span class="bar-fill" style="--bar-scale:${scale.toFixed(3)}"></span></span>
      <span class="bar-value">${row.count}<span class="bar-pct">${row.percent}%</span></span>
    </div>`;
    })
    .join("")}</div>`;
}

function severityStackHtml(rows) {
  if (!rows.length) return emptyState("暂无数据");
  const total = rows.reduce((sum, row) => sum + Number(row.count || 0), 0);
  if (!total) return emptyState("暂无数据");
  const segments = rows
    .filter((row) => row.count > 0)
    .map(
      (row) =>
        `<span class="severity-seg" data-tone="${esc(severityBarTone(row.key))}" style="width:${((row.count / total) * 100).toFixed(2)}%"></span>`,
    )
    .join("");
  const legend = rows
    .map(
      (row) => `
    <div class="severity-legend-row" data-tone="${esc(severityBarTone(row.key))}">
      <span class="severity-swatch" aria-hidden="true"></span>
      <span class="severity-legend-label">${esc(SEVERITY_LABELS[row.key] || row.key || "未标注")}</span>
      <span class="severity-legend-count">${row.count}</span>
      <span class="severity-legend-pct">${row.percent}%</span>
    </div>`,
    )
    .join("");
  return `<div class="severity-stack" role="img" aria-label="严重度分布">${segments}</div><div class="severity-legend">${legend}</div>`;
}

function dashboardFeedHtml(items) {
  const recent = [...items]
    .sort((a, b) => String(b.updated_at || "").localeCompare(String(a.updated_at || "")))
    .slice(0, DASHBOARD_FEED_LIMIT);
  if (!recent.length) return emptyState("暂无数据");
  return `<div class="feed-list">${recent
    .map(
      (item) => `
    <a class="feed-row" data-feed-case="${esc(item.case_id)}" href="#/cases/${encodePath(item.case_id)}">
      <span class="feed-main">
        <span class="feed-title">${esc(item.title || item.case_id)}</span>
        <span class="feed-id mono">${esc(shortId(item.case_id))}</span>
      </span>
      ${statusBadge(item.status)}
      <span class="feed-time" title="${esc(formatDate(item.updated_at))}">${esc(relativeTime(item.updated_at))}</span>
    </a>`,
    )
    .join("")}</div>`;
}

function dashboardBodyHtml(items) {
  if (!items.length) {
    return `<section class="surface dash-empty">
      <h2>暂无数据</h2>
      <p>暂无数据——在服务器上运行 <code>bash scripts/run_w5.sh</code> 生成演示数据</p>
    </section>`;
  }
  const counts = dashboardCounts(items);
  const share = (value) => (counts.total ? `${Math.round((value / counts.total) * 100)}%` : "0%");
  const statusRows = dashboardGroups(items, (item) => item.status, STATUS_OPTIONS);
  const severityRows = dashboardGroups(items, (item) => item.severity, SEVERITY_OPTIONS);
  const scenarioRows = dashboardGroups(items, (item) => String(item.scenario_id || "")).sort(
    (a, b) => b.count - a.count || a.key.localeCompare(b.key),
  );
  return `
    <div class="dash-summary">
      ${heroStatHtml("案件总数", counts.total, `${counts.total - counts.closed} 未关闭`)}
      <div class="stat-row">
        ${statCardHtml("待审批", counts.pending, `占 ${share(counts.pending)}`, counts.pending ? "warn" : "")}
        ${statCardHtml("高危 P1 + P2", counts.high, `占 ${share(counts.high)}`, counts.high ? "danger" : "")}
        ${statCardHtml("需人工", counts.human, `占 ${share(counts.human)}`, counts.human ? "warn" : "")}
        ${statCardHtml("已闭环", counts.closed, `占 ${share(counts.closed)}`, counts.closed ? "success" : "")}
      </div>
    </div>
    <div class="dist-grid">
      <section class="surface dist-block">
        <div class="surface-head"><h2>案件状态分布</h2><span class="meta">${statusRows.length} 种状态</span></div>
        ${barListHtml(statusRows, (row) => statusLabel(row.key), (row) => statusBarTone(row.key))}
      </section>
      <section class="surface dist-block">
        <div class="surface-head"><h2>严重度分布</h2><span class="meta">${severityRows.length} 个级别</span></div>
        ${severityStackHtml(severityRows)}
      </section>
      <section class="surface dist-block dist-wide">
        <div class="surface-head"><h2>场景分布</h2><span class="meta">${scenarioRows.length} 个场景</span></div>
        ${barListHtml(scenarioRows.slice(0, 8), (row) => row.key || "未标注", (_row, index) => index === 0 ? "accent" : "neutral")}
      </section>
    </div>
    <section class="surface dash-feed">
      <div class="surface-head"><h2>最近动态</h2><span class="meta">按更新时间倒序 · 前 ${DASHBOARD_FEED_LIMIT} 条</span></div>
      ${dashboardFeedHtml(items)}
    </section>
  `;
}

function refreshDashboardTimes(items) {
  const stamps = new Map(items.map((item) => [item.case_id, item.updated_at]));
  for (const row of $all("[data-feed-case]")) {
    const value = stamps.get(row.dataset.feedCase);
    const cell = row.querySelector(".feed-time");
    if (value && cell) cell.textContent = relativeTime(value);
  }
}

function renderDashboardData(items) {
  const body = $("#dash-body");
  if (!body) return;
  const signature = items.length
    ? items.map((item) => `${item.case_id}:${item.status}:${item.severity}:${item.updated_at}`).join("|")
    : "empty";
  if (signature !== dashboardSignature) {
    dashboardSignature = signature;
    body.innerHTML = dashboardBodyHtml(items);
  }
  refreshDashboardTimes(items);
  const stamp = $("#dash-refresh-time");
  if (stamp) {
    stamp.textContent = new Intl.DateTimeFormat("zh-CN", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(new Date());
  }
}

function setDashboardHealth(payload) {
  const light = $("#dash-health");
  const text = $("#dash-health-text");
  if (!light || !text) return;
  const healthy = Boolean(payload) && payload.status === "ok" && payload.db === "ok";
  light.dataset.state = healthy ? "up" : "down";
  text.textContent = healthy ? "系统正常" : "服务异常";
  light.title = healthy
    ? `healthz ok · version ${payload.version || "?"} · ${formatDate(payload.time)}`
    : "healthz 请求失败";
}

function relativeTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  const diff = Date.now() - date.getTime();
  if (diff < 60000) return "刚刚";
  const minutes = Math.floor(diff / 60000);
  if (minutes < 60) return `${minutes} 分钟前`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} 小时前`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days} 天前`;
  return formatTime(value);
}

async function refreshDashboard(token) {
  if (token !== viewToken || dashboardBusy) return;
  dashboardBusy = true;
  try {
    const [casesResult, healthResult] = await Promise.allSettled([
      fetchDashboardCases(),
      api("/healthz"),
    ]);
    if (token !== viewToken) return;
    setDashboardHealth(healthResult.status === "fulfilled" ? healthResult.value : null);
    if (casesResult.status === "rejected") {
      dashboardHasError = true;
      showError(casesResult.reason);
      return;
    }
    if (dashboardHasError) {
      dashboardHasError = false;
      clearError();
    }
    renderDashboardData(casesResult.value);
  } finally {
    dashboardBusy = false;
  }
}

async function renderDashboardView() {
  const token = ++viewToken;
  app.innerHTML = dashboardShellHtml();
  await refreshDashboard(token);
  if (token !== viewToken) return;
  if (dashboardTimer !== null) window.clearInterval(dashboardTimer);
  dashboardTimer = window.setInterval(() => {
    if (document.hidden) return;
    if (token !== viewToken) {
      stopDashboardPolling();
      return;
    }
    refreshDashboard(token);
  }, DASHBOARD_INTERVAL_MS);
}

/* ------------------------------------------------------------------ */
/* Bootstrap                                                           */
/* ------------------------------------------------------------------ */

const actorBox = document.querySelector(".actor-box");

function renderLogin(message = "") {
  if (logoutButton) logoutButton.hidden = true;
  app.innerHTML = `
    <section class="surface login-panel">
      <h1>登录 SOC-Agent</h1>
      <p class="muted">使用 API token 或 OIDC access token 建立服务端会话。令牌不会写入前端代码或 localStorage。</p>
      ${message ? `<p class="form-error">${esc(message)}</p>` : ""}
      <form id="login-form" class="login-form">
        <label class="field"><span>访问令牌</span><input type="password" name="token" autocomplete="off" required></label>
        <div class="form-actions"><button type="submit" class="primary">登录</button></div>
      </form>
      <p class="small muted">静态模式使用服务端配置的 analyst/approver token；OIDC 模式粘贴 access token。</p>
    </section>
  `;
  const form = $("#login-form");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const token = String(new FormData(form).get("token") || "").trim();
    if (!token) return;
    const button = form.querySelector("button[type=submit]");
    const done = setBusy(button, "登录中…");
    try {
      const response = await fetch("/v1/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ token }),
      });
      if (response.status === 404 || response.status === 401) {
        // 该本地服务未实现会话接口（返回 401/404）时，回退到 Bearer token；
        // 随后 /v1/me 仍会用同一 token 做真实校验，错误 token 不会通过。
        window.sessionStorage.setItem("soc-agent.token", token);
        if (await loadIdentity()) {
          renderRoute();
          return;
        }
        window.sessionStorage.removeItem("soc-agent.token");
        throw new ApiError("登录失败：服务端不支持会话接口，且 token 无效");
      }
      if (!response.ok) {
        const data = await response.json().catch(() => null);
        throw new ApiError(
          (data && data.error && data.error.message) || "登录失败",
          { status: response.status },
        );
      }
      if (await loadIdentity()) renderRoute();
    } catch (error) {
      showError(error);
      renderLogin(errorMessage(error));
    } finally {
      done();
    }
  });
}

async function loadIdentity() {
  const headers = new Headers({ Accept: "application/json" });
  applySessionHeaders(headers);
  const response = await fetch("/v1/me", {
    headers,
    credentials: "same-origin",
  });
  if (!response.ok) return false;
  currentIdentity = await response.json();
  actorOutput.textContent = currentIdentity.actor_id;
  actorOutput.title = `${currentIdentity.role} · ${currentIdentity.source}`;
  if (logoutButton) logoutButton.hidden = false;
  return true;
}

async function bootstrapAuth() {
  if (await loadIdentity()) {
    renderRoute();
    return;
  }
  renderLogin();
}

if (logoutButton) {
  logoutButton.addEventListener("click", async () => {
    await fetch("/v1/auth/session", {
      method: "DELETE",
      credentials: "same-origin",
    });
    window.sessionStorage.removeItem("soc-agent.token");
    currentIdentity = null;
    actorOutput.textContent = "未登录";
    actorOutput.title = "未登录";
    renderLogin();
  });
}

errorClose.addEventListener("click", clearError);
window.addEventListener("hashchange", renderRoute);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && dashboardTimer !== null) refreshDashboard(viewToken);
});

if (!window.location.hash) {
  window.history.replaceState(null, "", "#/dashboard");
}
bootstrapAuth();
