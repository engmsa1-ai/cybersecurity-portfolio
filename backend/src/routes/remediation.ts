import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), findingId: z.string().uuid() });
const bodySchema = z.object({
  description: z.string().trim().min(5).max(5000),
  dueDate: z.string().date().optional()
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

export const remediationRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string; findingId: string } }>(
    "/tenants/:tenantId/findings/:findingId/remediation-actions",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and finding identifiers are required." } });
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
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Client viewers require an explicit remediation assignment before viewing remediation details." } });
        }
        const result = await client.query(
          `SELECT r.id, r.description, r.due_date, r.status, r.completed_at, r.created_at
             FROM remediation_actions r
             JOIN findings f ON f.tenant_id = r.tenant_id AND f.id = r.finding_id
            WHERE r.tenant_id = $1 AND r.finding_id = $2
            ORDER BY r.created_at DESC
            LIMIT 200`,
          [params.data.tenantId, params.data.findingId]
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

  app.post<{ Params: { tenantId: string; findingId: string } }>(
    "/tenants/:tenantId/findings/:findingId/remediation-actions",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      const body = bodySchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and finding identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Remediation action details are invalid." } });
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
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot create remediation actions." } });
        }
        const finding = await client.query(
          "SELECT id FROM findings WHERE tenant_id = $1 AND id = $2",
          [params.data.tenantId, params.data.findingId]
        );
        if (finding.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "FINDING_NOT_FOUND", message: "Finding not found." } });
        }
        const result = await client.query(
          `INSERT INTO remediation_actions (tenant_id, finding_id, description, owner_user_id, due_date)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id, description, due_date, status, created_at`,
          [params.data.tenantId, params.data.findingId, body.data.description, context.userId, body.data.dueDate ?? null]
        );
        const action = result.rows[0] as { id: string };
        await client.query(
          `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES ($1, $2, 'remediation.created', 'remediation_action', $3, $4, 'success')`,
          [params.data.tenantId, context.userId, action.id, request.id]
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
