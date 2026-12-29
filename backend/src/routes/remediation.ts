import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";
import { remediationCreateSchema as bodySchema, remediationUpdateSchema } from "../schemas/requests.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), findingId: z.string().uuid() });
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
          `SELECT r.id, r.tenant_id, r.finding_id, r.description, r.owner_user_id,
                  r.due_date::text AS due_date, r.status,
                  to_char(r.completed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS completed_at,
                  to_char(r.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM remediation_actions r
             JOIN findings f ON f.tenant_id = r.tenant_id AND f.id = r.finding_id
            WHERE r.tenant_id = $1 AND r.finding_id = $2
            ORDER BY r.created_at DESC, r.id DESC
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
          "SELECT id, engagement_id FROM findings WHERE tenant_id = $1 AND id = $2",
          [params.data.tenantId, params.data.findingId]
        );
        if (finding.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "FINDING_NOT_FOUND", message: "Finding not found." } });
        }
        const requestedOwner = body.data.ownerUserId ?? context.userId;
        const ownerAssignment = await client.query(
          `SELECT 1 FROM memberships m
             JOIN app_users u ON u.id=m.user_id AND u.status='active'
             JOIN engagement_assignments ea ON ea.tenant_id=m.tenant_id AND ea.membership_id=m.id
            WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.status='active'
              AND ea.engagement_id=$3 AND ea.status='active'`,
          [params.data.tenantId, requestedOwner, finding.rows[0].engagement_id]
        );
        if (body.data.ownerUserId && ownerAssignment.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(400).send({ error: { code: "INVALID_REMEDIATION_OWNER", message: "Remediation owner must have an active assignment to this engagement." } });
        }
        const ownerUserId = ownerAssignment.rowCount === 1 ? requestedOwner : null;
        const result = await client.query(
          `INSERT INTO remediation_actions (tenant_id, finding_id, description, owner_user_id, due_date)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id, tenant_id, finding_id, description, owner_user_id, due_date::text AS due_date, status,
                     to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS completed_at,
                     to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at`,
          [params.data.tenantId, params.data.findingId, body.data.description, ownerUserId, body.data.dueDate ?? null]
        );
        const action = result.rows[0] as { id: string };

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

  app.patch<{ Params: { tenantId: string; findingId: string; actionId: string } }>(
    "/tenants/:tenantId/findings/:findingId/remediation-actions/:actionId",
    async (request, reply) => {
      const params = z.object({
        tenantId: z.string().uuid(),
        findingId: z.string().uuid(),
        actionId: z.string().uuid()
      }).safeParse(request.params);
      const body = remediationUpdateSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant, finding, and remediation identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "Remediation update details are invalid." } });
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
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot update remediation actions." } });
        }
        const finding = await client.query(
          "SELECT id, engagement_id FROM findings WHERE tenant_id=$1 AND id=$2",
          [params.data.tenantId, params.data.findingId]
        );
        if (finding.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "FINDING_NOT_FOUND", message: "Finding not found." } });
        }
        if (body.data.ownerUserId) {
          const assignment = await client.query(
            `SELECT 1 FROM memberships m
               JOIN app_users u ON u.id=m.user_id AND u.status='active'
               JOIN engagement_assignments ea ON ea.tenant_id=m.tenant_id AND ea.membership_id=m.id
              WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.status='active'
                AND ea.engagement_id=$3 AND ea.status='active'`,
            [params.data.tenantId, body.data.ownerUserId, finding.rows[0].engagement_id]
          );
          if (assignment.rowCount !== 1) {
            await client.query("ROLLBACK");
            return reply.code(400).send({ error: { code: "INVALID_REMEDIATION_OWNER", message: "Remediation owner must have an active assignment to this engagement." } });
          }
        }
        const result = await client.query(
          `UPDATE remediation_actions
              SET description=COALESCE($4,description),
                  due_date=COALESCE($5::date,due_date),
                  status=COALESCE($6,status),
                  owner_user_id=COALESCE($7::uuid,owner_user_id),
                  completed_at=CASE WHEN COALESCE($6,status)='completed' THEN COALESCE(completed_at,now())
                                    WHEN $6 IS NOT NULL THEN NULL ELSE completed_at END
            WHERE tenant_id=$1 AND finding_id=$2 AND id=$3
            RETURNING id, tenant_id, finding_id, description, owner_user_id, due_date::text AS due_date,
                      status,
                      to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS completed_at,
                      to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at`,
          [params.data.tenantId, params.data.findingId, params.data.actionId,
           body.data.description ?? null, body.data.dueDate ?? null,
           body.data.status ?? null, body.data.ownerUserId ?? null]
        );
        if (result.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "REMEDIATION_NOT_FOUND", message: "Remediation action not found." } });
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
