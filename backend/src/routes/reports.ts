import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";
import { reportRejectSchema as rejectSchema } from "../schemas/requests.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), engagementId: z.string().uuid() });
const reportParamsSchema = z.object({ tenantId: z.string().uuid(), reportId: z.string().uuid() });

async function resolveContext(client: import("pg").PoolClient, principal: { issuer: string; subject: string }, tenantId: string) {
  const userResult = await client.query(
    "SELECT id FROM app_users WHERE oidc_issuer = $1 AND oidc_subject = $2 AND status = 'active'",
    [principal.issuer, principal.subject]
  );
  if (userResult.rowCount !== 1) return null;
  const userId = String(userResult.rows[0].id);
  await client.query("SELECT set_config('app.user_id', $1, true)", [userId]);
  const membership = await client.query(
    "SELECT role FROM memberships WHERE tenant_id = $1 AND user_id = $2 AND status = 'active'",
    [tenantId, userId]
  );
  if (membership.rowCount !== 1) return null;
  await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
  return { userId, role: String(membership.rows[0].role) };
}

async function audit(client: import("pg").PoolClient, tenantId: string, userId: string, action: string, reportId: string, requestId: string) {
  await client.query(
    `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
     VALUES ($1, $2, $3, 'assessment_report', $4, $5, 'success')`,
    [tenantId, userId, action, reportId, requestId]
  );
}

export const reportRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/reports",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        const result = await client.query(
          `SELECT id, engagement_id, report_version, status, generated_by, approved_by, generated_at, approved_at, created_at
             FROM assessment_reports
            WHERE tenant_id = $1 AND engagement_id = $2
              AND ($3::text <> 'client_viewer' OR status = 'published')
            ORDER BY report_version DESC, id DESC LIMIT 100`,
          [params.data.tenantId, params.data.engagementId, context.role]
        );
        await client.query("COMMIT");
        return { items: result.rows };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.post<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/reports",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!["tenant_administrator", "engagement_manager", "assessor"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot create reports." } });
        }
        const engagement = await client.query(
          "SELECT id FROM engagements WHERE tenant_id = $1 AND id = $2 AND status IN ('active','in_review','completed')",
          [params.data.tenantId, params.data.engagementId]
        );
        if (engagement.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "Eligible engagement not found." } }); }
        // Serialize report version allocation per engagement to avoid concurrent duplicate versions.
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`${params.data.tenantId}:${params.data.engagementId}`]);
        const version = await client.query(
          "SELECT COALESCE(MAX(report_version), 0) + 1 AS next_version FROM assessment_reports WHERE tenant_id = $1 AND engagement_id = $2",
          [params.data.tenantId, params.data.engagementId]
        );
        const result = await client.query(
          `INSERT INTO assessment_reports (tenant_id, engagement_id, report_version, status, generated_by, generated_at)
           VALUES ($1, $2, $3, 'draft', $4, now())
           RETURNING id, engagement_id, report_version, status, generated_by, generated_at, created_at`,
          [params.data.tenantId, params.data.engagementId, Number(version.rows[0].next_version), context.userId]
        );
        const item = result.rows[0] as { id: string };
        await client.query("COMMIT");
        return reply.code(201).send({ item: result.rows[0], note: "Report workflow record created. PDF rendering and evidence attachment are not yet configured." });
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.post<{ Params: { tenantId: string; reportId: string } }>(
    "/tenants/:tenantId/reports/:reportId/submit",
    async (request, reply) => {
      const params = reportParamsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!["tenant_administrator", "engagement_manager"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot submit reports for review." } });
        }
        const result = await client.query(
          `UPDATE assessment_reports SET status = 'in_review'
            WHERE tenant_id = $1 AND id = $2 AND status = 'draft'
            RETURNING id`,
          [params.data.tenantId, params.data.reportId]
        );
        if (result.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(409).send({ error: { code: "INVALID_REPORT_STATE", message: "Report is missing or is not a draft." } }); }
        await client.query("COMMIT");
        return { status: "in_review" };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.post<{ Params: { tenantId: string; reportId: string } }>(
    "/tenants/:tenantId/reports/:reportId/approve",
    async (request, reply) => {
      const params = reportParamsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!["reviewer", "tenant_administrator"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Only an assigned reviewer or tenant administrator can approve reports." } });
        }
        if (context.role === "reviewer") {
          const assignment = await client.query(
            `SELECT 1
               FROM assessment_reports r
               JOIN engagement_assignments ea
                 ON ea.tenant_id = r.tenant_id AND ea.engagement_id = r.engagement_id
               JOIN memberships m
                 ON m.tenant_id = ea.tenant_id AND m.id = ea.membership_id
              WHERE r.tenant_id = $1 AND r.id = $2
                AND m.user_id = $3 AND m.role = 'reviewer' AND m.status = 'active'
                AND ea.assignment_role = 'reviewer' AND ea.status = 'active'`,
            [params.data.tenantId, params.data.reportId, context.userId]
          );
          if (assignment.rowCount !== 1) {
            await client.query("ROLLBACK");
            return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Reviewer assignment is required to decide this report." } });
          }
        }
        const result = await client.query(
          `UPDATE assessment_reports
              SET status = 'approved', approved_by = $3, approved_at = now()
            WHERE tenant_id = $1 AND id = $2 AND status = 'in_review' AND generated_by <> $3
            RETURNING id`,
          [params.data.tenantId, params.data.reportId, context.userId]
        );
        if (result.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(409).send({ error: { code: "SEPARATION_OF_DUTIES", message: "Report must be in review and cannot be approved by its generator." } }); }
        await client.query("COMMIT");
        return { status: "approved" };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.post<{ Params: { tenantId: string; reportId: string } }>(
    "/tenants/:tenantId/reports/:reportId/reject",
    async (request, reply) => {
      const params = reportParamsSchema.safeParse(request.params);
      const body = rejectSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "A rejection reason between 5 and 2000 characters is required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } });
        }
        if (!["reviewer", "tenant_administrator"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot reject reports." } });
        }
        if (context.role === "reviewer") {
          const assignment = await client.query(
            `SELECT 1
               FROM assessment_reports r
               JOIN engagement_assignments ea
                 ON ea.tenant_id = r.tenant_id AND ea.engagement_id = r.engagement_id
               JOIN memberships m
                 ON m.tenant_id = ea.tenant_id AND m.id = ea.membership_id
              WHERE r.tenant_id = $1 AND r.id = $2
                AND m.user_id = $3 AND m.role = 'reviewer' AND m.status = 'active'
                AND ea.assignment_role = 'reviewer' AND ea.status = 'active'`,
            [params.data.tenantId, params.data.reportId, context.userId]
          );
          if (assignment.rowCount !== 1) {
            await client.query("ROLLBACK");
            return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Reviewer assignment is required to decide this report." } });
          }
        }
        const result = await client.query(
          `UPDATE assessment_reports
              SET status = 'rejected', rejected_by = $3, rejected_at = now(), rejection_reason = $4
            WHERE tenant_id = $1 AND id = $2 AND status = 'in_review' AND generated_by <> $3
            RETURNING id`,
          [params.data.tenantId, params.data.reportId, context.userId, body.data.reason]
        );
        if (result.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(409).send({ error: { code: "SEPARATION_OF_DUTIES", message: "Report must be in review and cannot be rejected by its generator." } });
        }
        await client.query("COMMIT");
        return { status: "rejected" };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    }
  );

  app.post<{ Params: { tenantId: string; reportId: string } }>(
    "/tenants/:tenantId/reports/:reportId/publish",
    async (request, reply) => {
      const params = reportParamsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (context.role !== "tenant_administrator") {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Only a tenant administrator can publish reports." } });
        }
        const reportState = await client.query(
          "SELECT status FROM assessment_reports WHERE tenant_id = $1 AND id = $2",
          [params.data.tenantId, params.data.reportId]
        );
        if (reportState.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } });
        }
        if (String(reportState.rows[0].status) !== "approved") {
          await client.query("ROLLBACK");
          return reply.code(409).send({ error: { code: "INVALID_REPORT_STATE", message: "Only approved reports can be published." } });
        }
        // Fail closed: publication would imply a fixed report artifact, but private immutable
        // report storage and snapshot generation are not yet configured.
        await client.query("ROLLBACK");
        return reply.code(503).send({ error: { code: "REPORT_ARCHIVE_NOT_CONFIGURED", message: "Report publication is disabled until private immutable report storage and snapshot generation are configured." } });
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );
  app.get<{ Params: { tenantId: string; reportId: string } }>(
    "/tenants/:tenantId/reports/:reportId/preview",
    async (request, reply) => {
      const params = reportParamsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } }); }
        const report = await client.query(
          `SELECT r.id, r.report_version, r.status, r.generated_at, e.name AS engagement_name,
                  e.start_date, e.end_date
             FROM assessment_reports r
             JOIN engagements e ON e.tenant_id = r.tenant_id AND e.id = r.engagement_id
            WHERE r.tenant_id = $1 AND r.id = $2`,
          [params.data.tenantId, params.data.reportId]
        );
        if (report.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } }); }
        const item = report.rows[0] as { report_version: number; status: string; generated_at: Date | null; engagement_name: string; start_date: string | null; end_date: string | null };
        if (context.role === "client_viewer" && item.status !== "published") {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } });
        }
        const engagementId = await client.query(
          "SELECT engagement_id FROM assessment_reports WHERE tenant_id = $1 AND id = $2",
          [params.data.tenantId, params.data.reportId]
        );
        const id = String(engagementId.rows[0].engagement_id);
        const findings = await client.query(
          `SELECT title, description, severity, status, likelihood, impact
             FROM findings WHERE tenant_id = $1 AND engagement_id = $2
            ORDER BY created_at DESC, id DESC LIMIT 500`,
          [params.data.tenantId, id]
        );
        const controls = await client.query(
          `SELECT cd.framework, cd.control_code, cd.title, ca.status, ca.maturity_level, ca.review_status
             FROM control_assessments ca
             JOIN control_definitions cd ON cd.id = ca.control_definition_id
            WHERE ca.tenant_id = $1 AND ca.engagement_id = $2
            ORDER BY cd.framework, cd.control_code LIMIT 500`,
          [params.data.tenantId, id]
        );
        const esc = (value: unknown) => String(value ?? "").replace(/[&<>"']/g, ch => ({
          "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
        })[ch] ?? ch);
        const findingRows = findings.rows.map(row =>
          `<tr><td>${esc(row.severity)}</td><td>${esc(row.title)}</td><td>${esc(row.description)}</td><td>${esc(row.status)}</td><td>${esc(row.likelihood ?? "—")}</td><td>${esc(row.impact ?? "—")}</td></tr>`
        ).join("");
        const controlRows = controls.rows.map(row =>
          `<tr><td>${esc(row.framework)}</td><td>${esc(row.control_code)}</td><td>${esc(row.title)}</td><td>${esc(row.status)}</td><td>${esc(row.maturity_level ?? "—")}</td><td>${esc(row.review_status)}</td></tr>`
        ).join("");
        const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Assessment Report</title><style>body{font:15px/1.5 Arial,sans-serif;max-width:1100px;margin:32px auto;padding:0 20px;color:#172033}h1,h2{color:#17345b}table{border-collapse:collapse;width:100%;margin:14px 0 28px}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;vertical-align:top}th{background:#edf2f7}@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body><h1>Security Assessment Report</h1><p>Version ${esc(item.report_version)} · Status: ${esc(item.status)}</p><h2>Engagement</h2><p>${esc(item.engagement_name)}</p><p>Start: ${esc(item.start_date ?? "Not set")} · End: ${esc(item.end_date ?? "Not set")}</p><p>Generated: ${esc(item.generated_at?.toISOString() ?? "Not recorded")}</p><h2>Executive Summary</h2><p>Recorded findings: ${findings.rowCount ?? 0}. Control assessments: ${controls.rowCount ?? 0}.</p><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Title</th><th>Description</th><th>Status</th><th>Likelihood</th><th>Impact</th></tr></thead><tbody>${findingRows || "<tr><td colspan='6'>No findings recorded.</td></tr>"}</tbody></table><h2>Control Assessments</h2><table><thead><tr><th>Framework</th><th>Code</th><th>Control</th><th>Status</th><th>Maturity</th><th>Review</th></tr></thead><tbody>${controlRows || "<tr><td colspan='6'>No control assessments recorded.</td></tr>"}</tbody></table><p><strong>Notice:</strong> This is a live preview of current records, not a signed, immutable, or archived report artifact.</p></body></html>`;
        await client.query("COMMIT");
        return reply.type("text/html; charset=utf-8").header("Cache-Control", "no-store, private").send(html);
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );


  app.get<{ Params: { tenantId: string; reportId: string } }>(
    "/tenants/:tenantId/reports/:reportId/pdf",
    async (request, reply) => {
      const params = reportParamsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } }); }
        const report = await client.query(
          `SELECT r.id, r.report_version, r.status, r.generated_at, e.name AS engagement_name,
                  e.start_date, e.end_date
             FROM assessment_reports r
             JOIN engagements e ON e.tenant_id = r.tenant_id AND e.id = r.engagement_id
            WHERE r.tenant_id = $1 AND r.id = $2`,
          [params.data.tenantId, params.data.reportId]
        );
        if (report.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } }); }
        const item = report.rows[0] as { id: string; report_version: number; status: string; generated_at: Date | null; engagement_name: string; start_date: string | null; end_date: string | null };
        if (context.role === "client_viewer" && item.status !== "published") {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "REPORT_NOT_FOUND", message: "Report not found." } });
        }
        const engagement = await client.query(
          "SELECT engagement_id FROM assessment_reports WHERE tenant_id = $1 AND id = $2",
          [params.data.tenantId, params.data.reportId]
        );
        const engagementId = String(engagement.rows[0].engagement_id);
        const findings = await client.query(
          `SELECT title, description, severity, status, likelihood, impact
             FROM findings WHERE tenant_id = $1 AND engagement_id = $2
            ORDER BY created_at DESC, id DESC LIMIT 500`,
          [params.data.tenantId, engagementId]
        );
        const controls = await client.query(
          `SELECT cd.framework, cd.control_code, cd.title, ca.status, ca.maturity_level, ca.review_status
             FROM control_assessments ca
             JOIN control_definitions cd ON cd.id = ca.control_definition_id
            WHERE ca.tenant_id = $1 AND ca.engagement_id = $2
            ORDER BY cd.framework, cd.control_code LIMIT 500`,
          [params.data.tenantId, engagementId]
        );
        const renderedValues = [
          item.status,
          item.generated_at?.toISOString() ?? "",
          item.engagement_name,
          item.start_date ?? "",
          item.end_date ?? "",
          ...findings.rows.flatMap(row => [row.title, row.description, row.severity, row.status]),
          ...controls.rows.flatMap(row => [row.framework, row.control_code, row.title, row.status, row.review_status])
        ];
        if (renderedValues.some(value => !/^[\x00-\x7F]*$/.test(String(value ?? "")))) {
          await client.query("ROLLBACK");
          return reply.code(503).send({
            error: {
              code: "PDF_UNICODE_RENDERING_UNAVAILABLE",
              message: "PDF export is unavailable for non-ASCII content until a Unicode and right-to-left capable renderer is configured."
            }
          });
        }
        const printable = (value: unknown) => String(value ?? "");
        const PDFDocument = (await import("pdfkit")).default;
        const pdf = new PDFDocument({ size: "A4", margin: 48, bufferPages: false, info: {
          Title: `Global Line Assessment Report v${item.report_version}`,
          Author: "Global Line LTD",
          Subject: "Security assessment report"
        } });
        pdf.font("Helvetica-Bold").fontSize(20).text("GLOBAL LINE LTD", { align: "left" });
        pdf.moveDown(0.4).fontSize(15).text("SECURITY ASSESSMENT REPORT");
        pdf.moveDown(0.5).font(config.PDF_FONT_PATH ?? "Helvetica").fontSize(9).fillColor("#334155")
          .text(`Report ID: ${item.id}`)
          .text(`Version: ${item.report_version} | Status: ${item.status}`)
          .text(`Generated: ${item.generated_at?.toISOString() ?? "Not recorded"}`);
        pdf.moveDown().font("Helvetica-Bold").fontSize(13).fillColor("#17345b").text("Engagement");
        pdf.font("Helvetica").fontSize(10).fillColor("#172033")
          .text(printable(item.engagement_name))
          .text(`Start: ${item.start_date ?? "Not set"} | End: ${item.end_date ?? "Not set"}`);
        pdf.moveDown().font("Helvetica-Bold").fontSize(13).fillColor("#17345b").text("Executive Summary");
        pdf.font("Helvetica").fontSize(10).fillColor("#172033")
          .text(`Recorded findings: ${findings.rowCount ?? 0}`)
          .text(`Control assessments: ${controls.rowCount ?? 0}`);
        pdf.moveDown().font("Helvetica-Bold").fontSize(13).fillColor("#17345b").text("Findings");
        if (!findings.rows.length) pdf.font("Helvetica").fontSize(9).text("No findings recorded.");
        for (const [index, finding] of findings.rows.entries()) {
          pdf.moveDown(0.35).font(config.PDF_FONT_PATH ?? "Helvetica-Bold").fontSize(10).fillColor("#172033")
            .text(`${index + 1}. [${printable(finding.severity)}] ${printable(finding.title)}`);
          pdf.font("Helvetica").fontSize(9).fillColor("#334155")
            .text(printable(finding.description), { paragraphGap: 2 })
            .text(`Status: ${printable(finding.status)} | Likelihood: ${finding.likelihood ?? "N/A"} | Impact: ${finding.impact ?? "N/A"}`);
        }
        pdf.addPage().font("Helvetica-Bold").fontSize(13).fillColor("#17345b").text("Control Assessments");
        if (!controls.rows.length) pdf.font("Helvetica").fontSize(9).text("No control assessments recorded.");
        for (const [index, control] of controls.rows.entries()) {
          pdf.moveDown(0.35).font("Helvetica-Bold").fontSize(10).fillColor("#172033")
            .text(`${index + 1}. ${printable(control.framework)} / ${printable(control.control_code)}`);
          pdf.font("Helvetica").fontSize(9).fillColor("#334155")
            .text(printable(control.title))
            .text(`Status: ${printable(control.status)} | Maturity: ${control.maturity_level ?? "N/A"} | Review: ${printable(control.review_status)}`);
        }
        pdf.moveDown().font("Helvetica-Bold").fontSize(9).fillColor("#9a3412")
          .text("NOTICE: On-demand PDF export. This file is not digitally signed or stored as an immutable archive.");
        const pdfBytes = await new Promise<Buffer>((resolve, reject) => {
          const chunks: Buffer[] = [];
          pdf.on("data", (chunk: Buffer | Uint8Array) => chunks.push(Buffer.from(chunk)));
          pdf.once("end", () => resolve(Buffer.concat(chunks)));
          pdf.once("error", reject);
          pdf.end();
        });
        if (!pdfBytes.subarray(0, 5).equals(Buffer.from("%PDF-"))) {
          throw new Error("PDF renderer returned an invalid document.");
        }
        await audit(client, params.data.tenantId, context.userId, "report.pdf_generated", params.data.reportId, request.id);
        await client.query("COMMIT");
        return reply
          .type("application/pdf")
          .header("Cache-Control", "no-store, private")
          .header("X-Content-Type-Options", "nosniff")
          .header("Content-Disposition", `attachment; filename="global-line-assessment-${item.id}.pdf"`)
          .send(pdfBytes);
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

};
