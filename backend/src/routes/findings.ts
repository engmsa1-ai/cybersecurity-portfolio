import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";
import { findingCreateSchema as createSchema, findingUpdateSchema } from "../schemas/requests.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), engagementId: z.string().uuid() });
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

export const findingRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/findings",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and engagement identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });

      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } });
        }
        if (context.role === "client_viewer") {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Client viewers do not have direct finding access." } });
        }
        const result = await client.query(
          `SELECT id, tenant_id, engagement_id, control_assessment_id, title, description,
                  severity, status, likelihood, impact, owner_user_id, created_at
             FROM findings
            WHERE tenant_id = $1 AND engagement_id = $2
            ORDER BY created_at DESC, id DESC
            LIMIT 200`,
          [params.data.tenantId, params.data.engagementId]
        );
        await client.query("COMMIT");
        return { items: result.rows };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    }
  );

  app.post<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/findings",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      const body = createSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and engagement identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Finding details are invalid." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });

      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } });
        }
        if (!["tenant_administrator", "engagement_manager", "assessor"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot create findings." } });
        }

        const engagement = await client.query(
          "SELECT id FROM engagements WHERE tenant_id = $1 AND id = $2 AND status IN ('draft','active','in_review')",
          [params.data.tenantId, params.data.engagementId]
        );
        if (engagement.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "An active engagement was not found." } });
        }

        if (body.data.controlAssessmentId) {
          const control = await client.query(
            "SELECT id FROM control_assessments WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3",
            [params.data.tenantId, params.data.engagementId, body.data.controlAssessmentId]
          );
          if (control.rowCount !== 1) {
            await client.query("ROLLBACK");
            return reply.code(400).send({ error: { code: "INVALID_CONTROL_ASSESSMENT", message: "Control assessment does not belong to this engagement." } });
          }
        }

        let ownerUserId: string | null = null;
        const requestedOwner = body.data.ownerUserId ?? context.userId;
        const ownerAssignment = await client.query(
          `SELECT 1 FROM memberships m
             JOIN engagement_assignments ea ON ea.tenant_id = m.tenant_id AND ea.membership_id = m.id
            WHERE m.tenant_id = $1 AND m.user_id = $2
              AND m.status = 'active' AND ea.engagement_id = $3 AND ea.status = 'active'`,
          [params.data.tenantId, requestedOwner, params.data.engagementId]
        );
        if (body.data.ownerUserId && ownerAssignment.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(400).send({ error: { code: "INVALID_FINDING_OWNER", message: "Finding owner must have an active assignment to this engagement." } });
        }
        if (ownerAssignment.rowCount === 1) ownerUserId = requestedOwner;

        const result = await client.query(
          `INSERT INTO findings (tenant_id, engagement_id, control_assessment_id, title, description, severity, likelihood, impact, owner_user_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           RETURNING id, tenant_id, engagement_id, control_assessment_id, title, description,
                     severity, status, likelihood, impact, owner_user_id, created_at`,
          [params.data.tenantId, params.data.engagementId, body.data.controlAssessmentId ?? null,
           body.data.title, body.data.description, body.data.severity,
           body.data.likelihood ?? null, body.data.impact ?? null, ownerUserId]
        );
        await client.query("COMMIT");
        return reply.code(201).send({ item: result.rows[0] });
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    }
  );

  app.patch<{ Params: { tenantId: string; engagementId: string; findingId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/findings/:findingId",
    async (request, reply) => {
      const updateParams = z.object({
        tenantId: z.string().uuid(),
        engagementId: z.string().uuid(),
        findingId: z.string().uuid()
      }).safeParse(request.params);
      const body = findingUpdateSchema.safeParse(request.body);
      if (!updateParams.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant, engagement, and finding identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Finding update details are invalid." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });

      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, updateParams.data.tenantId);
        if (!context) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } });
        }
        if (!["tenant_administrator", "engagement_manager", "assessor"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot update findings." } });
        }
        const engagement = await client.query(
          "SELECT id FROM engagements WHERE tenant_id = $1 AND id = $2",
          [updateParams.data.tenantId, updateParams.data.engagementId]
        );
        if (engagement.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "Engagement not found." } });
        }
        if (body.data.ownerUserId) {
          const assignment = await client.query(
            `SELECT 1 FROM memberships m
               JOIN engagement_assignments ea ON ea.tenant_id = m.tenant_id AND ea.membership_id = m.id
              WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.status = 'active'
                AND ea.engagement_id = $3 AND ea.status = 'active'`,
            [updateParams.data.tenantId, body.data.ownerUserId, updateParams.data.engagementId]
          );
          if (assignment.rowCount !== 1) {
            await client.query("ROLLBACK");
            return reply.code(400).send({ error: { code: "INVALID_FINDING_OWNER", message: "Finding owner must have an active assignment to this engagement." } });
          }
        }
        const result = await client.query(
          `UPDATE findings
              SET title = COALESCE($4, title),
                  description = COALESCE($5, description),
                  severity = COALESCE($6, severity),
                  status = COALESCE($7, status),
                  likelihood = COALESCE($8, likelihood),
                  impact = COALESCE($9, impact),
                  owner_user_id = COALESCE($10, owner_user_id)
            WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3
            RETURNING id, tenant_id, engagement_id, control_assessment_id, title, description,
                      severity, status, likelihood, impact, owner_user_id, created_at`,
          [updateParams.data.tenantId, updateParams.data.engagementId, updateParams.data.findingId,
           body.data.title ?? null, body.data.description ?? null, body.data.severity ?? null,
           body.data.status ?? null, body.data.likelihood ?? null, body.data.impact ?? null,
           body.data.ownerUserId ?? null]
        );
        if (result.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "FINDING_NOT_FOUND", message: "Finding not found." } });
        }
        await client.query("COMMIT");
        return { item: result.rows[0] };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    }
  );
};
