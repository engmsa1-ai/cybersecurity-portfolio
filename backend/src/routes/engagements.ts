import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

const paramsSchema = z.object({ tenantId: z.string().uuid() });
const createSchema = z.object({
  name: z.string().trim().min(2).max(160),
  startDate: z.string().date().optional(),
  endDate: z.string().date().optional()
}).refine(value => !value.startDate || !value.endDate || value.endDate >= value.startDate, {
  message: "endDate must not be earlier than startDate"
});

async function resolveTenantContext(client: import("pg").PoolClient, principal: { issuer: string; subject: string }, tenantId: string) {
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

export const engagementRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string } }>("/tenants/:tenantId/engagements", async (request, reply) => {
    const parsed = paramsSchema.safeParse(request.params);
    if (!parsed.success) return reply.code(400).send({ error: { code: "INVALID_TENANT_ID", message: "A valid tenant identifier is required." } });
    if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const context = await resolveTenantContext(client, request.principal, parsed.data.tenantId);
      if (!context) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } });
      }

      if (context.role === "client_viewer") {
        await client.query("ROLLBACK");
        return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Client viewers require an explicit engagement assignment before engagement discovery." } });
      }

      const result = await client.query(
        `SELECT id, name, status, start_date, end_date, created_at
           FROM engagements
          WHERE tenant_id = $1
          ORDER BY created_at DESC
          LIMIT 100`,
        [parsed.data.tenantId]
      );
      await client.query("COMMIT");
      return { items: result.rows };
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  });

  app.post<{ Params: { tenantId: string } }>("/tenants/:tenantId/engagements", async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const body = createSchema.safeParse(request.body);
    if (!params.success) return reply.code(400).send({ error: { code: "INVALID_TENANT_ID", message: "A valid tenant identifier is required." } });
    if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Engagement details are invalid." } });
    if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const context = await resolveTenantContext(client, request.principal, params.data.tenantId);
      if (!context) {
        await client.query("ROLLBACK");
        return reply.code(404).send({ error: { code: "TENANT_NOT_FOUND", message: "Tenant or active membership not found." } });
      }
      if (!["tenant_administrator", "engagement_manager"].includes(context.role)) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot create engagements." } });
      }

      const result = await client.query(
        `INSERT INTO engagements (tenant_id, name, start_date, end_date, created_by)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, name, status, start_date, end_date, created_at`,
        [params.data.tenantId, body.data.name, body.data.startDate ?? null, body.data.endDate ?? null, context.userId]
      );
      const engagement = result.rows[0] as { id: string };
      await client.query(
        `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
         VALUES ($1, $2, 'engagement.created', 'engagement', $3, $4, 'success')`,
        [params.data.tenantId, context.userId, engagement.id, request.id]
      );
      await client.query("COMMIT");
      return reply.code(201).send({ item: result.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  });
};
