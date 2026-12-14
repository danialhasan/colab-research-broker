import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import type { IncomingHttpHeaders } from "node:http";
import { join } from "node:path";
import { Effect, Schema } from "effect";
import { StorageError } from "./errors.js";

const SCOPES = ["research:read", "research:run"];
const GRANTS = ["authorization_code", "refresh_token"];
const ACCESS_SECONDS = 30 * 86400;
const REFRESH_MS = 90 * 86400_000;
const CLIENT_HOSTS = ["openai.com", "chatgpt.com", "chatgpt.site"];

export function publicBaseUrl(headers: IncomingHttpHeaders): string | undefined {
  const first = (value: string | string[] | undefined) =>
    (Array.isArray(value) ? value[0] : value)?.split(",")[0]?.trim().toLowerCase();
  const host = first(headers["x-forwarded-host"] ?? headers.host);
  if (!host || !/^(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d+)?$/.test(host)) return;
  const proto = first(headers["x-forwarded-proto"]) ??
    (/\.trycloudflare\.com(?::\d+)?$/.test(host) ? "https" : "http");
  if (proto !== "http" && proto !== "https") return;
  return URL.parse(`${proto}://${host}`)?.origin;
}

export function discovery(path: string, base: string) {
  switch (path) {
    case "/.well-known/oauth-protected-resource":
    case "/.well-known/oauth-protected-resource/mcp":
      return {
        resource: `${base}/mcp`,
        authorization_servers: [base],
        bearer_methods_supported: ["header"],
        scopes_supported: SCOPES,
      };
    case "/.well-known/oauth-authorization-server":
    case "/.well-known/openid-configuration":
      return {
        issuer: base,
        authorization_endpoint: `${base}/oauth/authorize`,
        token_endpoint: `${base}/oauth/token`,
        registration_endpoint: `${base}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: GRANTS,
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
        scopes_supported: SCOPES,
      };
  }
}

function allowedRedirect(uri: unknown): uri is string {
  if (typeof uri !== "string" || uri.length > 2048 || /[\s\\#\x00-\x1f\x7f]/.test(uri)) return false;
  const authority = /^https?:\/\/([a-z0-9.-]+)(?::\d+)?(?:[/?]|$)/i.exec(uri)?.[1];
  const url = URL.parse(uri);
  if (!url || url.hostname !== authority?.toLowerCase()) return false;
  if (url.protocol === "http:") return ["localhost", "127.0.0.1"].includes(url.hostname);
  return url.protocol === "https:" &&
    url.hostname.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
    CLIENT_HOSTS.some(host => url.hostname === host || url.hostname.endsWith(`.${host}`));
}

const Client = Schema.Struct({
  client_id: Schema.String,
  client_name: Schema.String,
  redirect_uris: Schema.Array(Schema.String),
  scope: Schema.optional(Schema.String),
  createdAt: Schema.Number,
});
const TokenPair = Schema.Struct({
  client_id: Schema.String,
  scope: Schema.String,
  resource: Schema.optional(Schema.String),
  accessHash: Schema.String,
  accessExpiresAt: Schema.Number,
  refreshHash: Schema.String,
  refreshExpiresAt: Schema.Number,
});

interface Grant {
  client_id: string;
  scope: string;
  resource?: string;
}

interface AuthorizationCode extends Grant {
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: "S256";
  expiresAt: number;
}

function readOptional(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

function store<A>(dir: string, file: string, schema: Schema.Schema<A>) {
  const path = join(dir, file);
  const decode = Schema.decodeUnknownSync(Schema.Array(schema));
  return {
    read: () => decode(JSON.parse(readOptional(path) ?? "[]")),
    write(rows: readonly A[]) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = `${path}.${randomBytes(12).toString("hex")}.tmp`;
      try {
        writeFileSync(tmp, JSON.stringify(rows), { mode: 0o600, flag: "wx", flush: true });
        renameSync(tmp, path);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
          try { unlinkSync(tmp); } catch { /* Preserve the original error. */ }
        }
        throw error;
      }
    },
  };
}

function consumeArm(path: string): boolean {
  const raw = readOptional(path);
  if (!raw) return false;
  try {
    const expiresAt = JSON.parse(raw)?.expiresAt;
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) return false;
    // Only the request that successfully unlinks the arm can issue a code.
    unlinkSync(path);
    return true;
  } catch {
    return false;
  }
}

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

function matches(hash: string, candidate: Buffer): boolean {
  return /^[0-9a-f]{64}$/.test(hash) && timingSafeEqual(Buffer.from(hash, "hex"), candidate);
}

type Params = Record<string, unknown>;

function uniqueParams(params: URLSearchParams): Params | undefined {
  const fields = Object.fromEntries(params);
  return Object.keys(fields).length === params.size ? fields : undefined;
}

function parseBody(contentType: string, raw: string, allowForm: boolean): Params | undefined {
  const type = contentType.split(";")[0]?.trim().toLowerCase();
  if (type === "application/x-www-form-urlencoded" && allowForm) {
    return uniqueParams(new URLSearchParams(raw));
  }
  if (type !== "application/json") return;
  try {
    const value = JSON.parse(raw);
    if (value && typeof value === "object" && !Array.isArray(value)) return value;
  } catch {
    return;
  }
}

function validScope(scope: unknown): scope is string {
  if (typeof scope !== "string" || scope.length > SCOPES.join(" ").length) return false;
  const names = scope.split(" ");
  return new Set(names).size === names.length && names.every(s => SCOPES.includes(s));
}

function requestedScope(requested: unknown, permitted = SCOPES.join(" ")): string | undefined {
  const scope = requested === undefined ? permitted : requested;
  const allowed = permitted.split(" ");
  if (validScope(scope) && scope.split(" ").every(s => allowed.includes(s))) return scope;
}

type Reply = { status: number; body: unknown } | { status: 302; location: string };
const invalid = (error = "invalid_request"): Reply => ({ status: 400, body: { error } });

export function makeOAuth(dir: string) {
  const clients = store(dir, "oauth-clients.json", Client);
  const tokens = store(dir, "oauth-tokens.json", TokenPair);
  const codes = new Map<string, AuthorizationCode>();

  function register(params: Params): Reply {
    const { redirect_uris, client_name = "MCP client" } = params;
    if (!Array.isArray(redirect_uris) || redirect_uris.length < 1 || redirect_uris.length > 8 ||
        !redirect_uris.every(allowedRedirect)) return invalid("invalid_redirect_uri");
    if (typeof client_name !== "string" || client_name.length > 256) return invalid("invalid_client_metadata");
    const client = { client_id: randomBytes(24).toString("hex"), client_name, redirect_uris };
    const scope = requestedScope(params.scope);
    if (!scope) return invalid("invalid_client_metadata");
    clients.write([...clients.read(), {
      ...client, createdAt: Date.now(), ...(params.scope !== undefined && { scope }),
    }]);
    return {
      status: 201,
      body: { ...client, grant_types: GRANTS, response_types: ["code"], token_endpoint_auth_method: "none" },
    };
  }

  function authorize(params: Params, resource?: string): Reply {
    const { client_id, redirect_uri, code_challenge, code_challenge_method, state } = params;
    if (params.response_type !== "code" || typeof client_id !== "string" ||
        !allowedRedirect(redirect_uri) || code_challenge_method !== "S256" ||
        typeof code_challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(code_challenge)) {
      return invalid();
    }
    const client = clients.read().find(row => row.client_id === client_id);
    if (!client?.redirect_uris.includes(redirect_uri)) return invalid();
    const scope = requestedScope(params.scope, client.scope);
    if (!scope) return invalid("invalid_scope");
    if (!consumeArm(join(dir, "oauth-arm.json"))) {
      return {
        status: 403,
        body: { error: "access_denied", error_description: "OAuth pairing window is closed." },
      };
    }

    const now = Date.now();
    for (const [key, entry] of codes) if (entry.expiresAt <= now) codes.delete(key);
    const code = randomBytes(32).toString("hex");
    codes.set(code, {
      client_id, redirect_uri, code_challenge, code_challenge_method, scope, resource,
      expiresAt: now + 120_000,
    });
    const callback = new URL(redirect_uri);
    callback.searchParams.set("code", code);
    if (typeof state === "string") callback.searchParams.set("state", state);
    return { status: 302, location: callback.href };
  }

  function exchange(params: Params, target: string): Reply {
    const { grant_type, code, client_id, redirect_uri, code_verifier, refresh_token } = params;
    const now = Date.now();
    if (grant_type === "authorization_code") {
      if (typeof code !== "string") return invalid("invalid_grant");
      const entry = codes.get(code);
      codes.delete(code);
      if (!entry || entry.expiresAt <= now || entry.client_id !== client_id ||
          entry.redirect_uri !== redirect_uri || (entry.resource && entry.resource !== target) ||
          typeof code_verifier !== "string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(code_verifier)) {
        return invalid("invalid_grant");
      }
      const calculated = digest(code_verifier).toString("base64url");
      if (!timingSafeEqual(Buffer.from(calculated), Buffer.from(entry.code_challenge))) {
        return invalid("invalid_grant");
      }
      const scope = requestedScope(params.scope, entry.scope);
      if (!scope) return invalid("invalid_scope");
      const resource = entry.resource ?? (params.resource === target ? target : undefined);
      return mint({ client_id: entry.client_id, scope, resource }, now);
    } else if (grant_type !== "refresh_token") {
      return invalid("unsupported_grant_type");
    }

    if (typeof refresh_token !== "string" || !/^[a-f0-9]{64}$/.test(refresh_token)) {
      return invalid("invalid_grant");
    }
    const active = tokens.read().filter(pair => pair.refreshExpiresAt > now);
    const hash = digest(refresh_token);
    const previous = active.find(pair => matches(pair.refreshHash, hash));
    if (!previous || (client_id !== undefined && client_id !== previous.client_id) ||
        (previous.resource && previous.resource !== target)) {
      return invalid("invalid_grant");
    }
    const scope = requestedScope(params.scope, previous.scope);
    if (!scope) return invalid("invalid_scope");
    const resource = previous.resource ?? (params.resource === target ? target : undefined);
    return mint({ client_id: previous.client_id, scope, resource }, now, active.filter(pair => pair !== previous));
  }

  function mint(
    grant: Grant,
    now: number,
    active = tokens.read().filter(pair => pair.refreshExpiresAt > now),
  ): Reply {
    const access = randomBytes(32).toString("hex");
    const refresh = randomBytes(32).toString("hex");
    tokens.write([...active, {
      client_id: grant.client_id,
      scope: grant.scope,
      resource: grant.resource,
      accessHash: digest(access).toString("hex"),
      accessExpiresAt: now + ACCESS_SECONDS * 1000,
      refreshHash: digest(refresh).toString("hex"),
      refreshExpiresAt: now + REFRESH_MS,
    }]);
    return {
      status: 200,
      body: { access_token: access, token_type: "Bearer", expires_in: ACCESS_SECONDS, refresh_token: refresh, scope: grant.scope },
    };
  }

  return {
    accessScopes(token: string, base: string): string[] | undefined {
      if (!/^[a-f0-9]{64}$/.test(token)) return;
      const hash = digest(token);
      const now = Date.now();
      const pair = tokens.read().find(t => matches(t.accessHash, hash) && t.accessExpiresAt > now);
      if (pair?.resource && pair.resource !== `${base}/mcp`) return;
      if (pair && validScope(pair.scope)) return pair.scope.split(" ");
    },

    // Keep each read/modify/write in one synchronous turn of this broker's event loop.
    request(url: URL, method: string, base: string, contentType = "", raw = "") {
      return Effect.try({
        try: (): Reply => {
          if (method === "POST" && url.pathname === "/oauth/register") {
            const fields = parseBody(contentType, raw, false);
            return fields ? register(fields) : invalid();
          }
          const isAuthorize = method === "GET" && url.pathname === "/oauth/authorize";
          const isToken = method === "POST" && url.pathname === "/oauth/token";
          if (!isAuthorize && !isToken) return { status: 404, body: { error: "Not found" } };
          const fields = isAuthorize ? uniqueParams(url.searchParams) : parseBody(contentType, raw, true);
          if (!fields) return invalid();
          const target = `${base}/mcp`;
          if (fields.resource !== undefined && fields.resource !== target) return invalid("invalid_target");
          return isAuthorize ? authorize(fields, fields.resource) : exchange(fields, target);
        },
        catch: () => new StorageError({ message: "OAuth state unavailable." }),
      });
    },
  };
}
