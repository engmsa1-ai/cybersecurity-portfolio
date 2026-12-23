import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), engagementId: z.string().uuid() });
const createSchema = z.object({
  title: z.string().trim().min(3).max(200),
  description: z.string().trim().min(10).max(10_000),
  severity: z.enum(["informational", "low", "moderate", "high", "critical"]),
  likelihood: z.number().int().min(1).max(5).optional(),
  impact: z.number().int().min(1).max(5).optional()
});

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
          `SELECT id, title, description, severity, status, likelihood, impact, created_at
             FROM findings
            WHERE tenant_id = $1 AND engagement_id = $2
            ORDER BY created_at DESC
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

        const result = await client.query(
          `INSERT INTO findings (tenant_id, engagement_id, title, description, severity, likelihood, impact, owner_user_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, title, description, severity, status, likelihood, impact, created_at`,
          [params.data.tenantId, params.data.engagementId, body.data.title, body.data.description, body.data.severity,
           body.data.likelihood ?? null, body.data.impact ?? null, context.userId]
        );
        const finding = result.rows[0] as { id: string };
        await client.query(
          `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES ($1, $2, 'finding.created', 'finding', $3, $4, 'success')`,
          [params.data.tenantId, context.userId, finding.id, request.id]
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
};
