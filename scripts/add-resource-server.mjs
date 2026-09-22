#!/usr/bin/env node
// Register a protected resource (an API) so it may call POST /v1/oidc/introspect.
//
//   node scripts/add-resource-server.mjs <resource-identifier> [registry-file]
//
// RFC 7662 §4: BroAuth only answers introspection from authenticated,
// registered protected resources (DESIGN_DELTA #175). This generates a
// high-entropy secret for <resource-identifier> (the exact string clients pass
// as `resource` - usually the API's base URL), stores ONLY its SHA-256 in the
// registry, and prints the secret once. Give the secret to the API
// (BROAUTH_INTROSPECTION_SECRET for examples/protected-api/server.mjs); never
// commit it.
//
// Default registry: dev-resource-servers/resource-servers.json, which
// docker-compose.yml mounts into the coordinator. The coordinator reads the
// registry at startup, so restart it afterwards. For a real deployment, pass
// the path of the file BROAUTH_RESOURCE_SERVERS_FILE points at
// (docs/DEPLOYMENT.md).
import { randomBytes, createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync, chmodSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const [resource, registryArg] = process.argv.slice(2);
if (!resource) {
  console.error("usage: node scripts/add-resource-server.mjs <resource-identifier> [registry-file]");
  process.exit(2);
}
const registry = resolve(registryArg ?? `${repoRoot}/dev-resource-servers/resource-servers.json`);

let entries = [];
if (existsSync(registry)) {
  entries = JSON.parse(readFileSync(registry, "utf8"));
  if (!Array.isArray(entries)) throw new Error(`${registry} is not a JSON list`);
}
if (entries.some((e) => e.resource === resource)) {
  console.error(`${resource} is already registered in ${registry}; remove its entry to rotate its secret.`);
  process.exit(1);
}

const secret = randomBytes(32).toString("hex");
const secret_sha256 = createHash("sha256").update(secret).digest("hex");
entries.push({ resource, secret_sha256 });

mkdirSync(dirname(registry), { recursive: true });
writeFileSync(registry, JSON.stringify(entries, null, 2) + "\n");
// Hashes only: readable by the coordinator's non-root user inside its container.
chmodSync(registry, 0o644);

console.log(`Registered ${resource} in ${registry} (only its SHA-256 is stored).`);
console.log("");
console.log("Its introspection secret - shown once, keep it out of source control:");
console.log(`  export BROAUTH_INTROSPECTION_SECRET=${secret}`);
console.log("");
console.log("The coordinator reads the registry at startup:");
console.log("  docker compose restart broauth-server");
