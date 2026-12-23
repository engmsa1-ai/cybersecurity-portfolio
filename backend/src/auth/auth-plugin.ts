import fp from "fastify-plugin";
import type { FastifyPluginAsync } from "fastify";
import { verifyAccessToken, type Principal } from "./oidc.js";

declare module "fastify" {
  interface FastifyRequest {
    principal: Principal | null;
  }
}

const plugin: FastifyPluginAsync = async (app) => {
  app.decorateRequest("principal", null);

  app.addHook("onRequest", async (request, reply) => {
    if (request.url === "/health/live" || request.url === "/health/ready") return;

    const header = request.headers.authorization;
    if (!header?.startsWith("Bearer ")) {
      return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Authentication required." } });
    }

    try {
      request.principal = await verifyAccessToken(header.slice("Bearer ".length));
    } catch {
      return reply.code(401).send({ error: { code: "UNAUTHORIZED", message: "Invalid or expired access token." } });
    }
  });
};

export const authPlugin = fp(plugin, { name: "global-line-authentication" });
