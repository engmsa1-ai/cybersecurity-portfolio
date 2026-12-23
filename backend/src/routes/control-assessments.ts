import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), engagementId: z.string().uuid() });
const assessmentParams = paramsSchema.extend({ assessmentId: z.string().uuid() });
const createSchema = z.object({
  controlDefinitionId: z.string().uuid(),
  scopeItemId: z.string().uuid().optional(),
  maturityLevel: z.number().int().min(0).max(5).optional(),
  status: z.enum(["not_assessed", "in_progress", "needs_improvement", "meets_expectation", "out_of_scope"]).default("in_progress"),
  notes: z.string().max(5000).optional()
});
const reviewSchema = z.object({ decision: z.enum(["accepted", "rejected"]), notes: z.string().max(5000).optional() });

async function resolveContext(client: import("pg").PoolClient, principal: { issuer: string; subject: string }, tenantId: string) {
  const user = await client.query(
    "SELECT id FROM app_users WHERE oidc_issuer = $1 AND oidc_subject = $2 AND status = 'active'",
    [principal.issuer, principal.subject]
  );
  if (user.rowCount !== 1) return null;
  const userId = String(user.rows[0].id);
  await client.query("SELECT set_config('app.user_id', $1, true)", [userId]);
  const membership = await client.query(
    "SELECT role FROM memberships WHERE tenant_id = $1 AND user_id = $2 AND status = 'active'",
    [tenantId, userId]
  );
  if (membership.rowCount !== 1) return null;
  await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
  return { userId, role: String(membership.rows[0].role) };
}

export const controlAssessmentRoutes: FastifyPluginAsync = async (app) => {

  app.get<{ Params: { tenantId: string } }>(
    "/tenants/:tenantId/control-definitions",
    async (request, reply) => {
      const tenant = z.object({ tenantId: z.string().uuid() }).safeParse(request.params);
      if (!tenant.success) return reply.code(400).send({ error: { code: "INVALID_TENANT_ID", message: "A valid tenant identifier is required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, tenant.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        const result = await client.query(
          `SELECT id, framework, framework_version, control_code, title, description
             FROM control_definitions WHERE active = true
            ORDER BY framework, framework_version, control_code LIMIT 1000`
        );
        await client.query("COMMIT");
        return { items: result.rows };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.get<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/control-assessments",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (context.role === "client_viewer") {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Client viewers do not have direct control-assessment access." } });
        }
        const result = await client.query(
          `SELECT ca.id, ca.scope_item_id, ca.control_definition_id, cd.framework, cd.framework_version,
                  cd.control_code, cd.title, ca.maturity_level, ca.status, ca.assessor_user_id,
                  ca.reviewer_user_id, ca.assessed_at, ca.review_status, ca.notes, ca.created_at
             FROM control_assessments ca
             JOIN control_definitions cd ON cd.id = ca.control_definition_id
            WHERE ca.tenant_id = $1 AND ca.engagement_id = $2
            ORDER BY cd.framework, cd.control_code LIMIT 500`,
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
    "/tenants/:tenantId/engagements/:engagementId/control-assessments",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      const body = createSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Control assessment details are invalid." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!["tenant_administrator", "engagement_manager", "assessor"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot create control assessments." } });
        }
        const engagement = await client.query(
          "SELECT id FROM engagements WHERE tenant_id = $1 AND id = $2 AND status IN ('draft','active','in_review')",
          [params.data.tenantId, params.data.engagementId]
        );
        if (engagement.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "Engagement not found." } }); }
        const definition = await client.query("SELECT id FROM control_definitions WHERE id = $1 AND active = true", [body.data.controlDefinitionId]);
        if (definition.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(400).send({ error: { code: "CONTROL_NOT_FOUND", message: "Active control definition not found." } }); }
        if (body.data.scopeItemId) {
          const scope = await client.query(
            "SELECT id FROM scope_items WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3 AND scope_status = 'in_scope'",
            [params.data.tenantId, params.data.engagementId, body.data.scopeItemId]
          );
          if (scope.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(400).send({ error: { code: "SCOPE_ITEM_NOT_FOUND", message: "An in-scope asset for this engagement was not found." } }); }
        }
        const result = await client.query(
          `INSERT INTO control_assessments
             (tenant_id, engagement_id, scope_item_id, control_definition_id, maturity_level, status, assessor_user_id, assessed_at, notes)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8)
           RETURNING id, control_definition_id, maturity_level, status, assessor_user_id, review_status, assessed_at, created_at`,
          [params.data.tenantId, params.data.engagementId, body.data.scopeItemId ?? null, body.data.controlDefinitionId,
           body.data.maturityLevel ?? null, body.data.status, context.userId, body.data.notes ?? null]
        );
        const item = result.rows[0] as { id: string };
        await client.query(
          `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES ($1, $2, 'control_assessment.created', 'control_assessment', $3, $4, 'success')`,
          [params.data.tenantId, context.userId, item.id, request.id]
        );
        await client.query("COMMIT");
        return reply.code(201).send({ item: result.rows[0] });
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.post<{ Params: { tenantId: string; engagementId: string; assessmentId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/control-assessments/:assessmentId/review",
    async (request, reply) => {
      const params = assessmentParams.safeParse(request.params);
      const body = reviewSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Review decision is invalid." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!["tenant_administrator", "reviewer"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Reviewer role is required." } });
        }
        const result = await client.query(
          `UPDATE control_assessments
              SET review_status = $4, reviewer_user_id = $5
            WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3
              AND review_status = 'pending' AND assessor_user_id <> $5
            RETURNING id, review_status, reviewer_user_id`,
          [params.data.tenantId, params.data.engagementId, params.data.assessmentId, body.data.decision, context.userId]
        );
        if (result.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(409).send({ error: { code: "REVIEW_CONFLICT", message: "Assessment is missing, already reviewed, or cannot be self-reviewed." } }); }
        await client.query(
          `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome, metadata)
           VALUES ($1, $2, 'control_assessment.reviewed', 'control_assessment', $3, $4, 'success', $5::jsonb)`,
          [params.data.tenantId, context.userId, params.data.assessmentId, request.id, JSON.stringify({ decision: body.data.decision, notes: body.data.notes ?? null })]
        );
        await client.query("COMMIT");
        return { item: result.rows[0] };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );
};
