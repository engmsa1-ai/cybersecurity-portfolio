import { UserManager, WebStorageStateStore } from "oidc-client-ts";
import { isPublicInternetHost } from "./public-host.js";

const cfg = window.GLOBAL_LINE_CONFIG ?? {};
const $ = (id) => document.getElementById(id);
const state = { user: null, profile: null, tenant: null, engagement: null, data: {} };
const titleMap = { overview: "نمای کلی", engagements: "ارزیابی‌ها", findings: "یافته‌های امنیتی", controls: "کنترل‌های امنیتی", evidence: "مدارک و شواهد", reports: "گزارش‌ها", assignments: "تخصیص ارزیابی", audit: "رویدادهای حسابرسی", members: "اعضای سازمان" };
let manager = null;

function configured() {
  const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  let apiUrl;
  try { apiUrl = new URL(cfg.apiBaseUrl); } catch { return false; }
  const host = apiUrl.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  const loopback = host === "localhost" || host.endsWith(".localhost") || host === "0.0.0.0" || host === "::1" || host.startsWith("::ffff:") || /^127(?:\.\d{1,3}){3}$/.test(host);
  return apiUrl.protocol === "https:" && !loopback && !apiUrl.username && !apiUrl.password &&
    cfg.apiBaseUrl.endsWith("/api/v1") &&
    guid.test(cfg.tenantId || "") && guid.test(cfg.apiAudience || "") &&
    cfg.authority === `https://login.microsoftonline.com/${cfg.tenantId}/v2.0` &&
    guid.test(cfg.clientId || "") &&
    cfg.apiScope === `api://${cfg.apiAudience}/access_as_user`;
}
function notify(message, bad = false) {
  const el = $("notice");
  el.textContent = message;
  el.classList.toggle("error", bad);
  el.classList.remove("hidden");
}
function apiUrl(path) { return cfg.apiBaseUrl.replace(/\/$/, "") + path; }
async function api(path, options = {}) {
  if (!state.user?.access_token) throw new Error("ابتدا وارد حساب سازمانی شوید.");
  const response = await fetch(apiUrl(path), {
    ...options,
    headers: { "Authorization": `Bearer ${state.user.access_token}`, ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) },
    cache: "no-store"
  });
  if (!response.ok) {
    let message = `درخواست با خطای ${response.status} روبه‌رو شد.`;
    try { const body = await response.json(); message = body.error?.message || message; } catch {}
    throw new Error(message);
  }
  const type = response.headers.get("content-type") || "";
  return type.includes("application/json") ? response.json() : response.text();
}
function node(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = String(text);
  return el;
}

const entryDefinitions = {
  engagement: { title: "ایجاد ارزیابی جدید", fields: [
    ["name", "نام ارزیابی", "text", true], ["startDate", "تاریخ آغاز", "date", false], ["endDate", "تاریخ پایان", "date", false]
  ] },
  finding: { title: "ثبت یافته امنیتی", fields: [
    ["title", "عنوان یافته", "text", true], ["description", "شرح یافته", "textarea", true],
    ["severity", "شدت", "select", true, ["informational", "low", "moderate", "high", "critical"]],
    ["likelihood", "احتمال (۱ تا ۵)", "number", false], ["impact", "تأثیر (۱ تا ۵)", "number", false]
  ] },
  evidence: { title: "ثبت مشخصات مدرک", fields: [
    ["evidenceType", "نوع مدرک", "select", true, ["configuration", "screenshot", "log_export", "policy_document", "interview_note", "other"]],
    ["filename", "نام فایل", "text", true], ["mediaType", "نوع محتوا", "select", true, ["application/pdf", "text/plain", "text/csv", "application/json", "image/png", "image/jpeg", "image/webp", "application/zip"]],
    ["byteSize", "اندازه فایل به بایت", "number", true], ["sensitivity", "حساسیت", "select", true, ["internal", "confidential", "restricted"]]
  ] },
  remediation: { title: "ثبت اقدام اصلاحی", fields: [
    ["description", "شرح اقدام اصلاحی", "textarea", true], ["dueDate", "تاریخ هدف", "date", false]
  ] },
  control: { title: "ارزیابی کنترل امنیتی", fields: [
    ["controlDefinitionId", "کنترل", "select", true, []],
    ["maturityLevel", "سطح بلوغ (۰ تا ۵)", "number", false],
    ["status", "وضعیت", "select", true, ["not_assessed", "in_progress", "needs_improvement", "meets_expectation", "out_of_scope"]],
    ["notes", "یادداشت ارزیاب", "textarea", false]
  ] }
};
let entryContext = null;
function openEntry(type, context = {}) {
  const definition = entryDefinitions[type];
  if (!definition) return;
  entryContext = { type, ...context };
  $("entry-title").textContent = definition.title;
  const host = $("entry-fields");
  host.replaceChildren();
  for (const [name, label, kind, required, options] of definition.fields) {
    const wrapper = node("label", "entry-field");
    wrapper.append(node("span", "", label));
    let input;
    if (kind === "textarea") input = node("textarea");
    else if (kind === "select") {
      input = node("select");
      for (const value of options) { const option = node("option", "", value); option.value = value; input.append(option); }
    } else input = node("input");
    input.name = name;
    input.type = kind === "number" ? "number" : kind === "date" ? "date" : "text";
    if (kind === "number") { input.min = name === "maturityLevel" ? "0" : "1"; input.max = name === "byteSize" ? "25000000" : "5"; input.step = "1"; }
    input.required = required;
    wrapper.append(input);
    host.append(wrapper);
  }
  $("entry-dialog").showModal();
}
async function openControlEntry() {
  if (!state.engagement) return notify("ابتدا یک ارزیابی را انتخاب کنید.", true);
  if (!["tenant_administrator", "engagement_manager", "assessor"].includes(state.tenant?.role)) return notify("نقش شما اجازه ارزیابی کنترل را ندارد.", true);
  try {
    const result = await api(`/tenants/${activeTenant()}/control-definitions`);
    openEntry("control");
    const select = $("entry-form").elements.namedItem("controlDefinitionId");
    select.replaceChildren();
    for (const item of result.items || []) {
      const option = node("option", "", `${item.framework} · ${item.control_code} · ${item.title}`);
      option.value = item.id;
      select.append(option);
    }
    if (!select.options.length) notify("هیچ کنترل فعالی در فهرست کنترل‌ها ثبت نشده است.", true);
  } catch (error) { notify(error.message, true); }
}

function closeEntry() { $("entry-dialog").close(); entryContext = null; }
async function saveEntry(event) {
  event.preventDefault();
  if (!entryContext) return;
  const data = Object.fromEntries(new FormData($("entry-form")).entries());
  const type = entryContext.type;
  for (const [key, value] of Object.entries(data)) if (value === "") delete data[key];
  for (const key of ["likelihood", "impact", "byteSize", "maturityLevel"]) if (data[key] !== undefined) data[key] = Number(data[key]);
  if (type === "engagement") {
    await api(`/tenants/${activeTenant()}/engagements`, { method: "POST", body: JSON.stringify(data) });
    await loadEngagements();
  } else if (type === "finding") {
    await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/findings`, { method: "POST", body: JSON.stringify(data) });
    await loadFindings();
  } else if (type === "control") {
    await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/control-assessments`, { method: "POST", body: JSON.stringify(data) });
    await loadControls();
  } else if (type === "evidence") {
    await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/evidence`, { method: "POST", body: JSON.stringify(data) });
    await loadEvidence();
  } else if (type === "remediation") {
    await api(`/tenants/${activeTenant()}/findings/${encodeURIComponent(entryContext.findingId)}/remediation-actions`, { method: "POST", body: JSON.stringify(data) });
    notify("اقدام اصلاحی ثبت شد.");
  }
  closeEntry();
  notify("اطلاعات با موفقیت ثبت شد.");
}

function showView(name) {
  document.querySelectorAll(".view").forEach(v => v.classList.add("hidden"));
  $(`view-${name}`).classList.remove("hidden");
  document.querySelectorAll(".nav").forEach(b => b.classList.toggle("active", b.dataset.view === name));
  $("page-title").textContent = titleMap[name] || "نمای کلی";
}
function setRows(id, items, makeRow) {
  const host = $(id);
  host.replaceChildren();
  if (!items?.length) { host.className = "data-list empty"; host.textContent = "موردی برای نمایش وجود ندارد."; return; }
  host.className = "data-list";
  for (const item of items) host.append(makeRow(item));
}
function row(title, subtitle, tag, action) {
  const wrap = node("div", "data-row");
  const left = node("div");
  left.append(node("strong", "", title), node("small", "", subtitle || ""));
  wrap.append(left);
  const right = node("div");
  if (tag) right.append(node("span", "pill", tag));
  if (action) right.append(action);
  wrap.append(right);
  return wrap;
}
function button(label, handler) {
  const b = node("button", "btn ghost", label);
  b.type = "button";
  b.addEventListener("click", handler);
  return b;
}
function activeTenant() {
  if (!state.tenant) throw new Error("ابتدا سازمان را انتخاب کنید.");
  return encodeURIComponent(state.tenant.tenantId);
}
function activeEngagement() {
  if (!state.engagement) throw new Error("ابتدا ارزیابی را انتخاب کنید.");
  return encodeURIComponent(state.engagement.id);
}
async function loadProfile() {
  state.profile = await api("/me");
  const memberships = state.profile.memberships || [];
  if (memberships.length) {
    const prior = state.tenant?.tenantId;
    state.tenant = memberships.find(x => x.tenantId === prior) || memberships[0];
  } else state.tenant = null;
  $("user-label").textContent = state.profile.user?.displayName || state.profile.user?.email || "کاربر سازمانی";
  $("login-btn").classList.add("hidden");
  $("logout-btn").classList.remove("hidden");
  $("connection-label").textContent = "اتصال برقرار است";
  $("connection-label").previousElementSibling.style.background = "#39c68a";
  if (state.tenant) {
    const picker = node("select", "tenant-picker");
    picker.setAttribute("aria-label", "انتخاب سازمان");
    memberships.forEach(m => { const o = node("option", "", m.tenantName); o.value = m.tenantId; picker.append(o); });
    picker.value = state.tenant.tenantId;
    const old = $("tenant-picker"); if (old) old.remove();
    picker.id = "tenant-picker";
    picker.addEventListener("change", async () => {
      state.tenant = memberships.find(m => m.tenantId === picker.value) || null;
      state.engagement = null;
      await loadEngagements();
      updateMetrics();
    });
    $("topbar-tenant")?.remove();
    picker.id = "topbar-tenant";
    $("user-label").after(picker);
    await loadEngagements();
  } else notify("حساب شما فعال است، اما عضویت فعال در هیچ سازمانی ثبت نشده است.", true);
  updateMetrics();
}
function updateMetrics() {
  $("metric-engagements").textContent = state.data.engagements?.length ?? "—";
  $("metric-findings").textContent = state.data.findings?.length ?? "—";
  $("metric-controls").textContent = state.data.controls?.length ?? "—";
  $("metric-reports").textContent = state.data.reports?.length ?? "—";
}
async function loadEngagements() {
  if (!state.tenant) return;
  const result = await api(`/tenants/${activeTenant()}/engagements`);
  state.data.engagements = result.items || [];
  setRows("engagement-list", state.data.engagements, item => {
    const b = button("انتخاب ارزیابی", async () => {
      state.engagement = item;
      notify(`ارزیابی «${item.name}» انتخاب شد.`);
      await loadEngagements();
      updateMetrics();
    });
    return row(item.name, `شناسه: ${item.id} · تاریخ آغاز: ${item.start_date || "ثبت نشده"}`, item.status, b);
  });
  updateMetrics();
}
async function loadFindings() {
  const result = await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/findings`);
  state.data.findings = result.items || [];
  setRows("finding-list", state.data.findings, x => row(x.title, x.description, x.severity, button("اقدام اصلاحی", () => openEntry("remediation", { findingId: x.id }))));
  updateMetrics();
}
async function loadControls() {
  const result = await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/control-assessments`);
  state.data.controls = result.items || [];
  setRows("control-list", state.data.controls, x => {
    const canReview = ["reviewer", "tenant_administrator"].includes(state.tenant?.role) &&
      x.review_status === "pending" && x.assessor_user_id !== state.profile?.user?.id;
    const action = canReview ? button("تأیید کنترل", async () => {
      try {
        await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/control-assessments/${encodeURIComponent(x.id)}/review`, {
          method: "POST", body: JSON.stringify({ decision: "accepted" })
        });
        notify("تصمیم بازبینی ثبت شد.");
        await loadControls();
      } catch (error) { notify(error.message, true); }
    }) : null;
    return row(`${x.framework || ""} · ${x.control_code || ""} · ${x.title}`, x.notes || "بدون یادداشت", `بلوغ: ${x.maturity_level ?? "—"} · ${x.review_status || x.status}`, action);
  });
  updateMetrics();
}
async function loadEvidence() {
  const result = await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/evidence`);
  state.data.evidence = result.items || [];
  setRows("evidence-list", state.data.evidence, x => row(x.original_filename, `${x.media_type} · ${x.byte_size} bytes`, `${x.upload_status} / scan: ${x.scan_status}`));
}
async function loadReports() {
  const result = await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/reports`);
  state.data.reports = result.items || [];
  setRows("report-list", state.data.reports, x => {
    const actions = node("div");
    actions.append(button("پیش‌نمایش", () => previewReport(x.id)));
    actions.append(button("دریافت PDF", () => downloadReportPdf(x.id).catch(error => notify(error.message, true))));
    const role = state.tenant?.role;
    if (x.status === "draft" && ["tenant_administrator", "engagement_manager", "assessor"].includes(role)) {
      actions.append(button("ارسال برای بازبینی", async () => {
        try { await api(`/tenants/${activeTenant()}/reports/${encodeURIComponent(x.id)}/submit`, { method: "POST", body: "{}" }); notify("گزارش برای بازبینی ارسال شد."); await loadReports(); }
        catch (error) { notify(error.message, true); }
      }));
    }
    if (x.status === "in_review" && ["reviewer", "tenant_administrator"].includes(role) && x.generated_by !== state.profile?.user?.id) {
      actions.append(button("تأیید گزارش", async () => {
        try { await api(`/tenants/${activeTenant()}/reports/${encodeURIComponent(x.id)}/approve`, { method: "POST", body: "{}" }); notify("گزارش تأیید شد."); await loadReports(); }
        catch (error) { notify(error.message, true); }
      }));
    }
    if (x.status === "approved" && role === "tenant_administrator") {
      actions.append(node("span", "muted-note", "انتشار پس از راه‌اندازی آرشیو امن فعال می‌شود."));
    }
    return row(`گزارش نسخه ${x.report_version}`, `وضعیت: ${x.status} · ایجاد: ${x.generated_at || "—"}`, x.status, actions);
  });
  updateMetrics();
}
async function previewReport(reportId) {
  const html = await api(`/tenants/${activeTenant()}/reports/${encodeURIComponent(reportId)}/preview`);
  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  const link = node("a");
  link.href = url;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function downloadReportPdf(reportId) {
  const response = await fetch(apiUrl(`/tenants/${activeTenant()}/reports/${encodeURIComponent(reportId)}/pdf`), {
    headers: { Authorization: `Bearer ${state.user.access_token}` },
    cache: "no-store"
  });
  if (!response.ok) {
    let message = `درخواست PDF با خطای ${response.status} روبه‌رو شد.`;
    try { const body = await response.json(); message = body.error?.message || message; } catch {}
    throw new Error(message);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = node("a");
  link.href = url;
  link.download = `global-line-assessment-${reportId}.pdf`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function loadAssignments() {
  if (state.tenant?.role !== "tenant_administrator") {
    throw new Error("مدیریت تخصیص‌ها در رابط فعلی فقط برای مدیر سازمان فعال است.");
  }
  if (!state.engagement) throw new Error("ابتدا یک ارزیابی را انتخاب کنید.");
  const [assignmentResult, memberResult] = await Promise.all([
    api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/assignments`),
    api(`/tenants/${activeTenant()}/members`)
  ]);
  const assignments = assignmentResult.items || [];
  const members = memberResult.items || [];
  state.data.assignments = assignments;
  state.data.members = members;
  const activeByMember = new Map(assignments.filter(x => x.status === "active").map(x => [x.membership_id, x]));
  const host = $("assignment-list");
  host.replaceChildren();
  if (!members.length) {
    host.className = "data-list empty";
    host.textContent = "عضوی برای تخصیص در این سازمان ثبت نشده است.";
    return;
  }
  host.className = "data-list";
  for (const member of members) {
    const existing = activeByMember.get(member.id);
    const actions = node("div");
    const supported = member.status === "active" && ["engagement_manager", "assessor", "reviewer", "client_viewer"].includes(member.role);
    if (existing) {
      actions.append(node("span", "pill", existing.assignment_role));
      actions.append(button("لغو تخصیص", async () => {
        try {
          await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/assignments/${encodeURIComponent(existing.id)}`, { method: "DELETE" });
          notify("تخصیص عضو لغو شد و رویداد حسابرسی ثبت گردید.");
          await loadAssignments();
        } catch (error) { notify(error.message, true); }
      }));
    } else if (supported) {
      actions.append(button("تخصیص با نقش سازمانی", async () => {
        try {
          await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/assignments`, {
            method: "POST",
            body: JSON.stringify({ membershipId: member.id, assignmentRole: member.role })
          });
          notify("عضو با نقش سازمانی خود به ارزیابی تخصیص یافت.");
          await loadAssignments();
        } catch (error) { notify(error.message, true); }
      }));
    } else {
      actions.append(node("span", "muted-note", "این نقش قابل تخصیص به ارزیابی نیست."));
    }
    host.append(row(member.display_name || member.email || member.user_id, `${member.email || "بدون ایمیل"} · نقش سازمانی: ${member.role} · وضعیت: ${member.status}`, existing ? "فعال" : "بدون تخصیص", actions));
  }
  const history = assignments.filter(x => x.status === "revoked");
  for (const assignment of history) {
    const member = members.find(x => x.id === assignment.membership_id);
    host.append(row(member?.display_name || member?.email || assignment.membership_id, `تخصیص قبلی · ${assignment.assignment_role}`, "لغوشده"));
  }
}

async function loadMembers() {
  if (state.tenant?.role !== "tenant_administrator") throw new Error("دسترسی مدیریت اعضا فقط برای مدیر سازمان مجاز است.");
  const result = await api(`/tenants/${activeTenant()}/members`);
  state.data.members = result.items || [];
  setRows("member-list", state.data.members, member => {
    const actions = node("div");
    const roles = ["tenant_administrator", "engagement_manager", "assessor", "reviewer", "client_viewer"];
    const select = node("select", "tenant-picker");
    for (const role of roles) { const option = node("option", "", role); option.value = role; select.append(option); }
    select.value = member.role;
    const updateRole = button("ذخیره نقش", async () => {
      try {
        await api(`/tenants/${activeTenant()}/members/${encodeURIComponent(member.id)}`, { method: "PATCH", body: JSON.stringify({ role: select.value }) });
        notify("نقش عضو به‌روزرسانی شد.");
        await loadMembers();
      } catch (error) { notify(error.message, true); }
    });
    const statusButton = button(member.status === "active" ? "تعلیق عضو" : "فعال‌سازی عضو", async () => {
      try {
        const next = member.status === "active" ? "suspended" : "active";
        await api(`/tenants/${activeTenant()}/members/${encodeURIComponent(member.id)}`, { method: "PATCH", body: JSON.stringify({ status: next }) });
        notify("وضعیت عضویت به‌روزرسانی شد.");
        await loadMembers();
      } catch (error) { notify(error.message, true); }
    });
    actions.append(select, updateRole, statusButton);
    return row(member.display_name || member.email || member.user_id, member.email || "بدون ایمیل ثبت‌شده", member.status, actions);
  });
}

async function loadAudit() {
  const result = await api(`/tenants/${activeTenant()}/audit-events?limit=50`);
  setRows("audit-list", result.items || [], x => row(x.action, `${x.resource_type} · ${x.occurred_at}`, x.outcome));
}
async function refresh(name) {
  try {
    if (!state.user) throw new Error("برای مشاهده اطلاعات سازمانی ابتدا وارد شوید.");
    if (name === "engagements") await loadEngagements();
    else if (name === "findings") await loadFindings();
    else if (name === "controls") await loadControls();
    else if (name === "evidence") await loadEvidence();
    else if (name === "reports") await loadReports();
    else if (name === "audit") await loadAudit();
    else if (name === "members") await loadMembers();
    else if (name === "assignments") await loadAssignments();
    showView(name);
  } catch (error) { notify(error.message, true); }
}
async function login() {
  if (!configured()) return notify("پیکربندی Microsoft Entra ID و API هنوز کامل نیست. مدیر سامانه باید Tenant ID، شناسه برنامه SPA و API، Scope و نشانی HTTPS محیط آزمایشی را تنظیم کند.", true);
  await manager.signinRedirect();
}
async function logout() { if (manager) await manager.signoutRedirect(); }
async function boot() {
  document.querySelectorAll(".nav").forEach(b => b.addEventListener("click", () => refresh(b.dataset.view)));
  $("login-btn").addEventListener("click", () => login().catch(e => notify(e.message, true)));
  $("logout-btn").addEventListener("click", () => logout().catch(e => notify(e.message, true)));
  $("refresh-engagements").addEventListener("click", () => refresh("engagements"));
  $("refresh-findings").addEventListener("click", () => refresh("findings"));
  $("refresh-controls").addEventListener("click", () => refresh("controls"));
  $("refresh-evidence").addEventListener("click", () => refresh("evidence"));
  $("refresh-reports").addEventListener("click", () => refresh("reports"));
  $("refresh-audit").addEventListener("click", () => refresh("audit"));
  $("refresh-members").addEventListener("click", () => refresh("members"));
  $("refresh-assignments").addEventListener("click", () => refresh("assignments"));
  $("entry-close").addEventListener("click", closeEntry);
  $("entry-form").addEventListener("submit", event => saveEntry(event).catch(error => notify(error.message, true)));
  $("create-engagement").addEventListener("click", () => {
    if (!["tenant_administrator", "engagement_manager"].includes(state.tenant?.role)) return notify("نقش شما اجازه ایجاد ارزیابی را ندارد.", true);
    openEntry("engagement");
  });
  $("create-control").addEventListener("click", () => openControlEntry());
  $("create-finding").addEventListener("click", () => {
    if (!state.engagement) return notify("ابتدا یک ارزیابی را انتخاب کنید.", true);
    if (!["tenant_administrator", "engagement_manager", "assessor"].includes(state.tenant?.role)) return notify("نقش شما اجازه ثبت یافته را ندارد.", true);
    openEntry("finding");
  });
  $("create-evidence").addEventListener("click", () => {
    if (!state.engagement) return notify("ابتدا یک ارزیابی را انتخاب کنید.", true);
    if (!["tenant_administrator", "engagement_manager", "assessor"].includes(state.tenant?.role)) return notify("نقش شما اجازه ثبت مدرک را ندارد.", true);
    openEntry("evidence");
  });
  $("create-report").addEventListener("click", async () => {
    try {
      const result = await api(`/tenants/${activeTenant()}/engagements/${activeEngagement()}/reports`, { method: "POST", body: "{}" });
      notify(`پیش‌نویس گزارش نسخه ${result.item.report_version} ایجاد شد.`);
      await loadReports();
    } catch (error) { notify(error.message, true); }
  });
  if (!configured()) {
    $("login-btn").disabled = true;
    $("login-btn").textContent = "تنظیمات لازم است";
    $("connection-label").textContent = "پیکربندی نشده";
    return;
  }
  manager = new UserManager({
    authority: cfg.authority,
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    post_logout_redirect_uri: cfg.postLogoutRedirectUri,
    response_type: "code",
    scope: `${cfg.scope || "openid profile email"} ${cfg.apiScope}`,
    userStore: new WebStorageStateStore({ store: window.sessionStorage }),
    automaticSilentRenew: false,
    monitorSession: false,
    loadUserInfo: false
  });
  if (window.location.search.includes("code=") || window.location.search.includes("error=")) {
    try { await manager.signinRedirectCallback(); window.history.replaceState({}, document.title, window.location.pathname); }
    catch (error) { notify("ورود سازمانی تکمیل نشد: " + error.message, true); }
  }
  state.user = await manager.getUser();
  if (state.user && !state.user.expired) {
    try { await loadProfile(); } catch (error) { notify(error.message, true); }
  } else {
    $("connection-label").textContent = "آماده ورود";
  }
}
boot().catch(error => notify(error.message, true));
