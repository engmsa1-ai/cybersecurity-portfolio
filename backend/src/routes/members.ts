import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";
import { wouldRemoveLastActiveAdministrator, type MembershipRole, type MembershipStatus } from "../auth/membership-policy.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), membershipId: z.string().uuid().optional() });
const updateSchema = z.object({
  role: z.enum(["tenant_administrator", "engagement_manager", "assessor", "reviewer", "client_viewer"]).optional(),
  status: z.enum(["active", "suspended", "revoked"]).optional()
}).strict().refine(value => value.role !== undefined || value.status !== undefined);

async function resolveAdmin(client: import("pg").PoolClient, principal: { issuer: string; subject: string }, tenantId: string) {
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
  if (membership.rowCount !== 1 || membership.rows[0].role !== "tenant_administrator") return null;
  await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
  return { userId };
}

export const memberRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string } }>("/tenants/:tenantId/members", async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    if (!params.success) return reply.code(400).send({ error: { code: "INVALID_TENANT_ID", message: "A valid tenant identifier is required." } });
    if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const context = await resolveAdmin(client, request.principal, params.data.tenantId);
      if (!context) { await client.query("ROLLBACK"); return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Tenant administrator access is required." } }); }
      const result = await client.query(
        `SELECT m.id, m.user_id, u.email, u.display_name, m.role, m.status, m.created_at
           FROM memberships m JOIN app_users u ON u.id = m.user_id
          WHERE m.tenant_id = $1 ORDER BY m.created_at ASC LIMIT 500`,
        [params.data.tenantId]
      );
      await client.query("COMMIT");
      return { items: result.rows };
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally { client.release(); }
  });

  app.patch<{ Params: { tenantId: string; membershipId: string } }>(
    "/tenants/:tenantId/members/:membershipId",
    async (request, reply) => {
      const params = paramsSchema.extend({ membershipId: z.string().uuid() }).safeParse(request.params);
      const body = updateSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and membership identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Provide a valid role or status update." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveAdmin(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Tenant administrator access is required." } }); }
        // Serialize membership mutations per tenant so two administrators cannot concurrently remove each other.
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [params.data.tenantId]);
        // Revalidate the actor after taking the tenant lock. An administrator may
        // have been demoted/suspended while this request waited for the lock.
        const actorMembership = await client.query(
          `SELECT role, status FROM memberships
            WHERE tenant_id = $1 AND user_id = $2
            FOR UPDATE`,
          [params.data.tenantId, context.userId]
        );
        if (actorMembership.rowCount !== 1 ||
            actorMembership.rows[0].role !== "tenant_administrator" ||
            actorMembership.rows[0].status !== "active") {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "ADMINISTRATOR_ACCESS_REVOKED", message: "Active tenant administrator access is required." } });
        }
        const current = await client.query(
          "SELECT id, role, status FROM memberships WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
          [params.data.tenantId, params.data.membershipId]
        );
        if (current.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "MEMBERSHIP_NOT_FOUND", message: "Membership not found." } }); }
        const nextRole = body.data.role ?? (String(current.rows[0].role) as MembershipRole);
        const nextStatus = body.data.status ?? (String(current.rows[0].status) as MembershipStatus);
        const removesAdmin = current.rows[0].role === "tenant_administrator" && current.rows[0].status === "active"
          && (nextRole !== "tenant_administrator" || nextStatus !== "active");
        if (removesAdmin) {
          const remaining = await client.query(
            `SELECT count(*)::int AS count FROM memberships
              WHERE tenant_id = $1 AND status = 'active' AND role = 'tenant_administrator' AND id <> $2`,
            [params.data.tenantId, params.data.membershipId]
          );
          if (wouldRemoveLastActiveAdministrator({
            currentRole: String(current.rows[0].role),
            currentStatus: String(current.rows[0].status),
            nextRole,
            nextStatus,
            otherActiveAdministratorCount: Number(remaining.rows[0].count)
          })) {
            await client.query("ROLLBACK");
            return reply.code(409).send({ error: { code: "LAST_ADMIN_PROTECTION", message: "The final active tenant administrator cannot be demoted or suspended." } });
          }
        }
        const updated = await client.query(
          `UPDATE memberships SET role = $3, status = $4
            WHERE tenant_id = $1 AND id = $2
            RETURNING id, user_id, role, status, created_at`,
          [params.data.tenantId, params.data.membershipId, nextRole, nextStatus]
        );
        await client.query(
          `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome, metadata)
           VALUES ($1, $2, 'membership.updated', 'membership', $3, $4, 'success', $5::jsonb)`,
          [params.data.tenantId, context.userId, params.data.membershipId, request.id, JSON.stringify({ role: nextRole, status: nextStatus })]
        );
        await client.query("COMMIT");
        return { item: updated.rows[0] };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );
};
