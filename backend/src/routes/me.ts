import type { FastifyPluginAsync } from "fastify";
import { pool } from "../db.js";

export const meRoutes: FastifyPluginAsync = async (app) => {
  app.get("/me", async (request, reply) => {
    if (!request.principal) {
      return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
    }

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const userResult = await client.query(
        `SELECT id, email, display_name
           FROM app_users
          WHERE oidc_issuer = $1 AND oidc_subject = $2 AND status = 'active'`,
        [request.principal.issuer, request.principal.subject]
      );

      if (userResult.rowCount !== 1) {
        await client.query("ROLLBACK");
        return reply.code(403).send({ error: { code: "ACCOUNT_NOT_ACTIVE", message: "No active platform account." } });
      }

      const user = userResult.rows[0] as { id: string; email: string | null; display_name: string | null };
      await client.query("SELECT set_config('app.user_id', $1, true)", [user.id]);

      const memberships = await client.query(
        `SELECT m.tenant_id, t.display_name AS tenant_name, m.role
           FROM memberships m
           JOIN tenants t ON t.id = m.tenant_id AND t.status = 'active'
          WHERE m.user_id = $1 AND m.status = 'active'
          ORDER BY t.display_name`,
        [user.id]
      );

      await client.query("COMMIT");
      return {
        user: { id: user.id, email: user.email, displayName: user.display_name },
        memberships: memberships.rows.map(row => ({
          tenantId: row.tenant_id,
          tenantName: row.tenant_name,
          role: row.role
        }))
      };
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  });
};
