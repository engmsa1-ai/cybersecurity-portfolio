import Fastify from "fastify";
import helmet from "@fastify/helmet";
import cors from "@fastify/cors";
import rateLimit from "@fastify/rate-limit";
import { config } from "./config.js";
import { authPlugin } from "./auth/auth-plugin.js";
import { meRoutes } from "./routes/me.js";
import { engagementRoutes } from "./routes/engagements.js";
import { assignmentRoutes } from "./routes/assignments.js";
import { findingRoutes } from "./routes/findings.js";
import { remediationRoutes } from "./routes/remediation.js";
import { reportRoutes } from "./routes/reports.js";
import { memberRoutes } from "./routes/members.js";
import { auditRoutes } from "./routes/audit.js";
import { controlAssessmentRoutes } from "./routes/control-assessments.js";
import { evidenceRoutes } from "./routes/evidence.js";
import { pool } from "./db.js";

export async function buildApp() {
  const app = Fastify({
    logger: { level: config.LOG_LEVEL, redact: ["req.headers.authorization"] },
    trustProxy: false,
    bodyLimit: 1_000_000,
    requestTimeout: 15_000
  });

  await app.register(helmet);
  await app.register(cors, { origin: config.CORS_ORIGIN, credentials: false, methods: ["GET", "POST", "PATCH", "DELETE"], allowedHeaders: ["Authorization", "Content-Type"] });
  await app.register(rateLimit, { max: 100, timeWindow: "1 minute" });
  await app.register(authPlugin);

  app.get("/health/live", async () => ({ status: "ok" }));

  app.get("/health/ready", async (_request, reply) => {
    try {
      await pool.query("SELECT 1");
      return { status: "ready" };
    } catch {
      return reply.code(503).send({ status: "not_ready" });
    }
  });

  await app.register(meRoutes, { prefix: "/api/v1" });
  await app.register(engagementRoutes, { prefix: "/api/v1" });
  await app.register(assignmentRoutes, { prefix: "/api/v1" });
  await app.register(findingRoutes, { prefix: "/api/v1" });
  await app.register(remediationRoutes, { prefix: "/api/v1" });
  await app.register(reportRoutes, { prefix: "/api/v1" });
  await app.register(memberRoutes, { prefix: "/api/v1" });
  await app.register(auditRoutes, { prefix: "/api/v1" });
  await app.register(controlAssessmentRoutes, { prefix: "/api/v1" });
  await app.register(evidenceRoutes, { prefix: "/api/v1" });

  app.setNotFoundHandler((_request, reply) => {
    return reply.code(404).send({ error: { code: "NOT_FOUND", message: "Resource not found." } });
  });

  app.setErrorHandler((error, request, reply) => {
    const errorName = error instanceof Error ? error.name : "UnknownError";
    const errorCode =
      typeof error === "object" && error !== null && "code" in error && typeof error.code === "string"
        ? error.code
        : undefined;
    request.log.error({ err: { name: errorName, code: errorCode } }, "Request failed");
    return reply.code(500).send({ error: { code: "INTERNAL_ERROR", message: "An unexpected error occurred.", requestId: request.id } });
  });

  return app;
}
