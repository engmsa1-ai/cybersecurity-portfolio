import { z } from "zod";
import { isSafeEvidenceFilename } from "../security/evidence-filename.js";

export const findingCreateSchema = z.object({
  title: z.string().trim().min(3).max(200),
  description: z.string().trim().min(10).max(10_000),
  severity: z.enum(["informational", "low", "moderate", "high", "critical"]),
  likelihood: z.number().int().min(1).max(5).optional(),
  impact: z.number().int().min(1).max(5).optional(),
  controlAssessmentId: z.string().uuid().optional(),
  ownerUserId: z.string().uuid().optional()
}).strict();

export const findingUpdateSchema = z.object({
  title: z.string().trim().min(3).max(200).optional(),
  description: z.string().trim().min(10).max(10_000).optional(),
  severity: z.enum(["informational", "low", "moderate", "high", "critical"]).optional(),
  status: z.enum(["open", "accepted", "in_remediation", "resolved", "closed"]).optional(),
  likelihood: z.number().int().min(1).max(5).optional(),
  impact: z.number().int().min(1).max(5).optional(),
  ownerUserId: z.string().uuid().optional()
}).strict().refine(value => Object.keys(value).length > 0, "At least one finding field must be provided.");

export const remediationCreateSchema = z.object({
  description: z.string().trim().min(5).max(5000),
  dueDate: z.string().date().optional(),
  ownerUserId: z.string().uuid().optional()
}).strict();

export const remediationUpdateSchema = z.object({
  description: z.string().trim().min(5).max(5000).optional(),
  dueDate: z.string().date().optional(),
  status: z.enum(["planned", "in_progress", "blocked", "completed", "cancelled"]).optional(),
  ownerUserId: z.string().uuid().optional()
}).strict().refine(value => Object.keys(value).length > 0, "At least one remediation field must be provided.");

export const evidenceCreateSchema = z.object({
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

const allowedEvidenceMediaTypes = new Set([
  "application/pdf", "text/plain", "text/csv", "application/json",
  "image/png", "image/jpeg", "image/webp", "application/zip"
]);

export function isAllowedEvidenceMediaType(value: string): boolean {
  return allowedEvidenceMediaTypes.has(value.trim().toLowerCase());
}

export const reportRejectSchema = z.object({
  reason: z.string().trim().min(5).max(2000)
}).strict();
