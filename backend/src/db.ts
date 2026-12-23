import pg from "pg";
import { config } from "./config.js";

export const pool = new pg.Pool({
  connectionString: config.DATABASE_URL,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
  ssl: config.NODE_ENV === "production" ? { rejectUnauthorized: true } : undefined
});

pool.on("error", (error) => {
  // Never log connection strings or query parameters.
  console.error("Unexpected idle PostgreSQL client error", { name: error.name });
});
