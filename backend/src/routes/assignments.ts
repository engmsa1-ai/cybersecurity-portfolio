import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";

const paramsSchema = z.object({
  tenantId: z.string().uuid(),
  engagementId: z.string().uuid()
});
const assignmentParamsSchema = paramsSchema.extend({ assignmentId: z.string().uuid() });
const createSchema = z.object({
  membershipId: z.string().uuid(),
  assignmentRole: z.enum(["engagement_manager", "assessor", "reviewer", "client_viewer"])
}).strict();

type Principal = { issuer: string; subject: string };
type AssignmentContext = { userId: string; membershipId: string; role: string };

async function resolveAssignmentContext(
  client: import("pg").PoolClient,
  principal: Principal,
  tenantId: string,
  requestId: string
): Promise<AssignmentContext | null> {
  const user = await client.query(
    "SELECT id FROM app_users WHERE oidc_issuer = $1 AND oidc_subject = $2 AND status = 'active'",
    [principal.issuer, principal.subject]
  );
  if (user.rowCount !== 1) return null;
  const userId = String(user.rows[0].id);
  await client.query("SELECT set_config('app.user_id', $1, true)", [userId]);
  await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
  await client.query("SELECT set_config('app.request_id', $1, true)", [requestId]);
  const membership = await client.query(
    "SELECT id, role FROM memberships WHERE tenant_id = $1 AND user_id = $2 AND status = 'active'",
    [tenantId, userId]
  );
  if (membership.rowCount !== 1) return null;
  return {
    userId,
    membershipId: String(membership.rows[0].id),
    role: String(membership.rows[0].role)
  };
}

function canManageAssignments(context: AssignmentContext): boolean {
  return context.role === "tenant_administrator" || context.role === "engagement_manager";
}

function canGrantRole(context: AssignmentContext, assignmentRole: string): boolean {
  if (context.role === "tenant_administrator") return true;
  return context.role === "engagement_manager" &&
    (assignmentRole === "assessor" || assignmentRole === "client_viewer");
}

export const assignmentRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/assignments",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and engagement identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveAssignmentContext(client, request.principal, params.data.tenantId, request.id);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_OR_MEMBERSHIP_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!canManageAssignments(context)) { await client.query("ROLLBACK"); return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Assignment management access is required." } }); }
        const result = await client.query(
          `SELECT ea.id, ea.membership_id, m.user_id, u.email, u.display_name,
                  ea.assignment_role, ea.status, ea.assigned_at, ea.revoked_at
             FROM engagement_assignments ea
             JOIN memberships m ON m.id = ea.membership_id AND m.tenant_id = ea.tenant_id
             JOIN app_users u ON u.id = m.user_id
            WHERE ea.tenant_id = $1 AND ea.engagement_id = $2
            ORDER BY ea.assigned_at DESC, ea.id DESC`,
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
    "/tenants/:tenantId/engagements/:engagementId/assignments",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      const body = createSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant and engagement identifiers are required." } });
      if (!body.success) return reply.code(400).send({ error: { code: "INVALID_REQUEST", message: "A valid membership and assignment role are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveAssignmentContext(client, request.principal, params.data.tenantId, request.id);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_OR_MEMBERSHIP_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!canManageAssignments(context) || !canGrantRole(context, body.data.assignmentRole)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot grant this assignment." } });
        }
        const target = await client.query(
          "SELECT id, role FROM memberships WHERE tenant_id = $1 AND id = $2 AND status = 'active' FOR KEY SHARE",
          [params.data.tenantId, body.data.membershipId]
        );
        if (target.rowCount !== 1 || String(target.rows[0].role) !== body.data.assignmentRole) {
          await client.query("ROLLBACK");
          return reply.code(422).send({ error: { code: "INVALID_TARGET_MEMBERSHIP", message: "The target must be an active membership with the same tenant role as the requested assignment." } });
        }
        const result = await client.query(
          `INSERT INTO engagement_assignments
             (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id, tenant_id, engagement_id, membership_id, assignment_role, status, assigned_at, revoked_at`,
          [params.data.tenantId, params.data.engagementId, body.data.membershipId, body.data.assignmentRole, context.membershipId]
        );
        await client.query("COMMIT");
        return reply.code(201).send({ item: result.rows[0] });
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        if (typeof error === "object" && error !== null && "code" in error && error.code === "23505") {
          return reply.code(409).send({ error: { code: "ASSIGNMENT_ALREADY_EXISTS", message: "An active assignment already exists for this member and engagement." } });
        }
        if (typeof error === "object" && error !== null && "code" in error && error.code === "42501") {
          return reply.code(403).send({ error: { code: "ASSIGNMENT_POLICY_DENIED", message: "Database policy denied this assignment." } });
        }
        throw error;
      } finally { client.release(); }
    }
  );

  app.delete<{ Params: { tenantId: string; engagementId: string; assignmentId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/assignments/:assignmentId",
    async (request, reply) => {
      const params = assignmentParamsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid tenant, engagement, and assignment identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveAssignmentContext(client, request.principal, params.data.tenantId, request.id);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "TENANT_OR_MEMBERSHIP_NOT_FOUND", message: "Tenant or active membership not found." } }); }
        if (!canManageAssignments(context)) { await client.query("ROLLBACK"); return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Assignment management access is required." } }); }
        const result = await client.query(
          `UPDATE engagement_assignments
              SET status = 'revoked', revoked_at = now()
            WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3 AND status = 'active'
            RETURNING id, engagement_id, membership_id, assignment_role, status, revoked_at`,
          [params.data.tenantId, params.data.engagementId, params.data.assignmentId]
        );
        if (result.rowCount !== 1) {
          await client.query("ROLLBACK");
          return reply.code(404).send({ error: { code: "ACTIVE_ASSIGNMENT_NOT_FOUND", message: "Active assignment not found." } });
        }
        await client.query("COMMIT");
        return { item: result.rows[0] };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        if (typeof error === "object" && error !== null && "code" in error && error.code === "42501") {
          return reply.code(403).send({ error: { code: "ASSIGNMENT_POLICY_DENIED", message: "Database policy denied this operation." } });
        }
        throw error;
      } finally { client.release(); }
    }
  );
};
