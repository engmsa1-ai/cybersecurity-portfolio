import { randomUUID } from "node:crypto";
import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import { pool } from "../db.js";
import { isSafeEvidenceFilename } from "../security/evidence-filename.js";

const paramsSchema = z.object({ tenantId: z.string().uuid(), engagementId: z.string().uuid() });
const evidenceParams = paramsSchema.extend({ evidenceId: z.string().uuid() });
export const createSchema = z.object({
  evidenceType: z.enum(["configuration", "screenshot", "log_export", "policy_document", "interview_note", "other"]),
  filename: z.string().trim().min(1).refine(
    isSafeEvidenceFilename,
    "Filename must be at most 255 characters and contain no path separators or control characters."
  ),
  mediaType: z.string().trim().min(3).max(120),
  byteSize: z.number().int().min(1).max(25_000_000),
  controlAssessmentId: z.string().uuid().optional(),
  sensitivity: z.enum(["internal", "confidential", "restricted"]).default("confidential"),
  retentionUntil: z.string().datetime({ offset: true }).optional()
}).strict();

async function resolveContext(client: import("pg").PoolClient, principal: { issuer: string; subject: string }, tenantId: string) {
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
  if (membership.rowCount !== 1) return null;
  await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
  return { userId, role: String(membership.rows[0].role) };
}

const allowedTypes = new Set(["application/pdf", "text/plain", "text/csv", "application/json", "image/png", "image/jpeg", "image/webp", "application/zip"]);

export function isAllowedEvidenceMediaType(value: string): boolean {
  return allowedTypes.has(value.trim().toLowerCase());
}

export const evidenceRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Params: { tenantId: string; engagementId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/evidence",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "Engagement or membership not found." } }); }
        if (context.role === "client_viewer") {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Client viewers do not have evidence metadata access." } });
        }
        const result = await client.query(
          `SELECT id, evidence_type, original_filename, media_type, byte_size, sensitivity,
                  verification_status, upload_status, scan_status, control_assessment_id, collected_at, uploaded_at, retention_until, created_at
             FROM evidence_references
            WHERE tenant_id = $1 AND engagement_id = $2
            ORDER BY created_at DESC, id DESC LIMIT 200`,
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
    "/tenants/:tenantId/engagements/:engagementId/evidence",
    async (request, reply) => {
      const params = paramsSchema.safeParse(request.params);
      const body = createSchema.safeParse(request.body);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!body.success || !isAllowedEvidenceMediaType(body.data.mediaType)) {
        return reply.code(400).send({ error: { code: "UNSUPPORTED_EVIDENCE", message: "Evidence metadata or media type is not permitted." } });
      }
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "Engagement or membership not found." } }); }
        if (!["tenant_administrator", "engagement_manager", "assessor"].includes(context.role)) {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Your role cannot register evidence." } });
        }
        const engagement = await client.query(
          "SELECT id FROM engagements WHERE tenant_id = $1 AND id = $2 AND status IN ('draft','active','in_review')",
          [params.data.tenantId, params.data.engagementId]
        );
        if (engagement.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "ENGAGEMENT_NOT_FOUND", message: "Eligible engagement not found." } }); }
        if (body.data.controlAssessmentId) {
          const control = await client.query(
            "SELECT id FROM control_assessments WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3",
            [params.data.tenantId, params.data.engagementId, body.data.controlAssessmentId]
          );
          if (control.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(400).send({ error: { code: "CONTROL_ASSESSMENT_NOT_FOUND", message: "Control assessment does not belong to this engagement." } }); }
        }
        const objectKey = `quarantine/${params.data.tenantId}/${randomUUID()}`;
        const result = await client.query(
          `INSERT INTO evidence_references
             (tenant_id, engagement_id, control_assessment_id, evidence_type, storage_object_key,
              original_filename, media_type, byte_size, sensitivity, retention_until, upload_status, scan_status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending','pending')
           RETURNING id, evidence_type, original_filename, media_type, byte_size, sensitivity,
                     verification_status, upload_status, scan_status, control_assessment_id, collected_at, uploaded_at, retention_until, created_at`,
          [params.data.tenantId, params.data.engagementId, body.data.controlAssessmentId ?? null,
           body.data.evidenceType, objectKey, body.data.filename, body.data.mediaType.toLowerCase(),
           body.data.byteSize, body.data.sensitivity, body.data.retentionUntil ?? null]
        );
        const item = result.rows[0] as { id: string };
        await client.query(
          `INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES ($1,$2,'evidence.metadata_registered','evidence_reference',$3,$4,'success')`,
          [params.data.tenantId, context.userId, item.id, request.id]
        );
        await client.query("COMMIT");
        return reply.code(201).send({
          item,
          upload: { available: false, state: "storage_not_configured" },
          note: "Metadata is registered only. No upload URL is issued and no file is stored until a private object-storage provider and malware-scanning pipeline are configured."
        });
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );

  app.get<{ Params: { tenantId: string; engagementId: string; evidenceId: string } }>(
    "/tenants/:tenantId/engagements/:engagementId/evidence/:evidenceId",
    async (request, reply) => {
      const params = evidenceParams.safeParse(request.params);
      if (!params.success) return reply.code(400).send({ error: { code: "INVALID_PARAMETERS", message: "Valid identifiers are required." } });
      if (!request.principal) return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const context = await resolveContext(client, request.principal, params.data.tenantId);
        if (!context) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "EVIDENCE_NOT_FOUND", message: "Evidence not found." } }); }
        if (context.role === "client_viewer") {
          await client.query("ROLLBACK");
          return reply.code(403).send({ error: { code: "FORBIDDEN", message: "Client viewers do not have evidence metadata access." } });
        }
        const result = await client.query(
          `SELECT id, evidence_type, original_filename, media_type, byte_size, sensitivity,
                  verification_status, upload_status, scan_status, collected_at, uploaded_at, retention_until, created_at
             FROM evidence_references WHERE tenant_id = $1 AND engagement_id = $2 AND id = $3`,
          [params.data.tenantId, params.data.engagementId, params.data.evidenceId]
        );
        if (result.rowCount !== 1) { await client.query("ROLLBACK"); return reply.code(404).send({ error: { code: "EVIDENCE_NOT_FOUND", message: "Evidence not found." } }); }
        await client.query("COMMIT");
        return { item: result.rows[0] };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally { client.release(); }
    }
  );
};
