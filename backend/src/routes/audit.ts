import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

const paramsSchema = z.object({ tenantId: z.string().uuid() });
const querySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  before: z.string().datetime({ offset: true }).optional(),
  beforeId: z.string().regex(/^[1-9][0-9]*$/).optional()
}).refine(value => (value.before === undefined) === (value.beforeId === undefined), {
  message: "before and beforeId must be provided together"
});

export const auditRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string }; Querystring: { limit?: string; before?: string; beforeId?: string } }>(
    "/tenants/:tenantId/audit-events",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      const query = querySchema.safeParse(request.query);
      if (!params.success || !query.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Invalid tenant or pagination parameters." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const user = await client.query(
          "SELECT id FROM app_users WHERE oidc_issuer = $1 AND oidc_subject = $2 AND status = 'active'",
          [request.principal.issuer, request.principal.subject]
        );
        if (user.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(403).send({ error: { code: "ACCOUNT_NOT_ACTIVE", message: "Active account required." } }); }
        const userId = String(user.rows[0].id);
        await client.query("SELECT set_config('app.user_id', $1, true)", [userId]);
        const membership = await client.query(
          "SELECT role FROM memberships WHERE tenant_id = $1 AND user_id = $2 AND status = 'active'",
          [params.data.tenantId, userId]
        );
        if (membership.rowCount !== 1 || !["tenant_administrator", "reviewer"].includes(String(membership.rows[0].role))) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Audit-log access is restricted to administrators and reviewers." } });
        }
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [params.data.tenantId]);
        const result = await client.query(
          `SELECT id, actor_user_id, action, resource_type, resource_id, occurred_at, request_id, outcome, metadata
             FROM audit_events
            WHERE tenant_id = $1
              AND ($2::timestamptz IS NULL OR (occurred_at, id) < ($2::timestamptz, $3::bigint))
            ORDER BY occurred_at DESC, id DESC
            LIMIT $4`,
          [params.data.tenantId, query.data.before ?? null, query.data.beforeId ?? null, query.data.limit]
        );
        await client.query("COMMIT");
        const last = result.rows.at(-1) as { occurred_at: Date; id: string } | undefined;
        return {
          items: result.rows,
          page: {
            limit: query.data.limit,
            nextBefore: last?.occurred_at ?? null,
            nextBeforeId: last ? String(last.id) : null
          }
        };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );
};
