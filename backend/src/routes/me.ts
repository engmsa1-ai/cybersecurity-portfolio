import type { FastifyPluginAsync } from "fastify";
import { pool } from "../db.js";

export const meRoutes: FastifyPluginAsync = async (app) => {
  app.get("/me", async (request, reply) => {
    if (!request.principal) {
      return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
    }

    const result = await pool.query(
      `SELECT u.id AS user_id, u.email, u.display_name,
              m.tenant_id, t.display_name AS tenant_name, m.role, m.status
         FROM app_users u
         LEFT JOIN memberships m ON m.user_id = u.id AND m.status = 'active'
         LEFT JOIN tenants t ON t.id = m.tenant_id AND t.status = 'active'
        WHERE u.oidc_issuer = $1 AND u.oidc_subject = $2 AND u.status = 'active'
        ORDER BY t.display_name`,
      [request.principal.issuer, request.principal.subject]
    );

    if (result.rowCount === 0) {
      return reply.code(403).send({ error: { code: "MEMBERSHIP_REQUIRED", message: "No active platform account or membership." } });
    }

    const first = result.rows[0] as { user_id: string; email: string | null; display_name: string | null };
    return {
      user: { id: first.user_id, email: first.email, displayName: first.display_name },
      memberships: result.rows.filter(row => row.tenant_id !== null).map(row => ({
        tenantId: row.tenant_id,
        tenantName: row.tenant_name,
        role: row.role,
        status: row.status
      }))
    };
  });
};
