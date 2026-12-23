import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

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
            ORDER BY report_version DESC LIMIT 100`,
          [params.data.tenantId, params.data.engagementId]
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
        await audit(client, params.data.tenantId, context.userId, "report.draft_created", item.id, request.id);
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
        await audit(client, params.data.tenantId, context.userId, "report.submitted", params.data.reportId, request.id);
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
        const result = await client.query(
          `UPDATE assessment_reports
              SET status = 'approved', approved_by = $3, approved_at = now()
            WHERE tenant_id = $1 AND id = $2 AND status = 'in_review' AND generated_by <> $3
            RETURNING id`,
          [params.data.tenantId, params.data.reportId, context.userId]
        );
        if (result.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(409).send({ error: { code: "SEPARATION_OF_DUTIES", message: "Report must be in review and cannot be approved by its generator." } }); }
        await audit(client, params.data.tenantId, context.userId, "report.approved", params.data.reportId, request.id);
        await client.query("COMMIT");
        return { status: "approved" };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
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
        const result = await client.query(
          `UPDATE assessment_reports SET status = 'published'
            WHERE tenant_id = $1 AND id = $2 AND status = 'approved'
            RETURNING id`,
          [params.data.tenantId, params.data.reportId]
        );
        if (result.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(409).send({ error: { code: "INVALID_REPORT_STATE", message: "Only approved reports can be published." } }); }
        await audit(client, params.data.tenantId, context.userId, "report.published", params.data.reportId, request.id);
        await client.query("COMMIT");
        return { status: "published" };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );
};
