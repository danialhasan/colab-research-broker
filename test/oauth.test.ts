import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Effect, Layer } from "effect";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BrokerConfig, loadConfigFromEnv } from "../src/config.js";
import { publicBaseUrl } from "../src/oauth.js";
import { redactSecrets } from "../src/redaction.js";
import { buildLiveServicesLayer, type RunningBrokerServer } from "../src/server.js";
import { brokerFetch as fetch, startTestBroker } from "./http.js";

const staticToken = "ab".repeat(32);
const redirect_uri = "https://chatgpt.com/connector/oauth/callback?app=test";
const verifier = "A._~-0123456789".repeat(4);
const hash = (value: string) => createHash("sha256").update(value);
const challenge = hash(verifier).digest("base64url");
const scopes = ["research:read", "research:run"];
const state = "state with + / ? & =";
const day = 86400_000;
type Tokens = { access_token: string; refresh_token: string; scope: string };

describe("broker OAuth", () => {
  let dir: string;
  let server: RunningBrokerServer;
  const file = (name: string) => join(dir, `oauth-${name}.json`);
  const read = (name: string) => readFileSync(file(name), "utf8");
  const arm = (expiresAt = Date.now() + 180_000) =>
    writeFileSync(file("arm"), JSON.stringify({ expiresAt }), { mode: 0o600 });

  async function start() {
    const config = await Effect.runPromise(loadConfigFromEnv({
      PORT: "0",
      BROKER_AUTH_TOKEN: staticToken,
      BROKER_STATE_PATH: join(dir, "state.json"),
      BROKER_TOKEN_PATH: join(dir, "token"),
      PRNG_FORENSICS_DIR: dir,
      BROKER_LOG_DIR: dir,
    }));
    server = await startTestBroker(buildLiveServicesLayer(Layer.succeed(BrokerConfig, config)));
  }

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "broker-oauth-"));
    await start();
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await server?.close();
    rmSync(dir, { recursive: true, force: true });
  });

  function post(path: string, body: unknown, headers: Record<string, string> = {}) {
    return fetch(server.url + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
  }

  async function register() {
    const response = await post("/oauth/register", { redirect_uris: [redirect_uri], client_name: "Test" });
    expect(response.status).toBe(201);
    const client = await response.json() as { client_id: string };
    expect(client).toEqual({
      client_id: expect.any(String), client_name: "Test", redirect_uris: [redirect_uri],
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
      token_endpoint_auth_method: "none",
    });
    return client.client_id;
  }

  function authorize(client_id: string, extra: Record<string, string> = {}) {
    const query = new URLSearchParams({
      client_id, redirect_uri, response_type: "code", state, code_challenge: challenge,
      code_challenge_method: "S256", scope: scopes.join(" "), ...extra,
    });
    return fetch(`${server.url}/oauth/authorize?${query}`, { redirect: "manual" });
  }

  async function issue(client_id: string, scope = scopes.join(" ")) {
    arm();
    const response = await authorize(client_id, { scope });
    expect(response.status).toBe(302);
    expect(existsSync(file("arm"))).toBe(false);
    const callback = new URL(response.headers.get("location")!);
    expect(callback.searchParams.get("app")).toBe("test");
    expect(callback.searchParams.get("state")).toBe(state);
    const code = callback.searchParams.get("code")!;
    expect(Boolean(code)).toBe(true);
    callback.searchParams.delete("code");
    callback.searchParams.delete("state");
    expect(callback.href).toBe(redirect_uri);
    return { grant_type: "authorization_code", client_id, redirect_uri, code, code_verifier: verifier };
  }

  function form(fields: Record<string, string>) {
    return fetch(server.url + "/oauth/token", { method: "POST", body: new URLSearchParams(fields) });
  }

  function rpc(token: string, method: string, params = {}, session?: string) {
    return post("/mcp", { jsonrpc: "2.0", id: 1, method, params }, {
      Authorization: `Bearer ${token}`,
      ...(session && { "Mcp-Session-Id": session }),
    });
  }

  it("derives both discovery documents and the bearer challenge from the public origin", async () => {
    const headers = { "X-Forwarded-Host": "broker.trycloudflare.com" };
    const base = "https://broker.trycloudflare.com";
    for (const path of ["oauth-protected-resource", "oauth-protected-resource/mcp"]) {
      const res = await fetch(`${server.url}/.well-known/${path}`, { headers });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        resource: base + "/mcp", authorization_servers: [base],
        bearer_methods_supported: ["header"], scopes_supported: scopes,
      });
    }
    for (const path of ["oauth-authorization-server", "openid-configuration"]) {
      const res = await fetch(`${server.url}/.well-known/${path}`, { headers });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        issuer: base, authorization_endpoint: base + "/oauth/authorize",
        token_endpoint: base + "/oauth/token", registration_endpoint: base + "/oauth/register",
        response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
        scopes_supported: scopes,
      });
    }
    for (const path of ["/mcp", "/mcp/wrong"]) {
      const res = await fetch(server.url + path, { headers });
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe(
        `Bearer realm="colab-research-broker", resource_metadata="${base}/.well-known/oauth-protected-resource"`,
      );
    }
    expect(publicBaseUrl({ host: "localhost:4789" })).toBe("http://localhost:4789");
    expect(publicBaseUrl({ host: "internal", "x-forwarded-host": "public.example:8443, internal",
      "x-forwarded-proto": "https, http" })).toBe("https://public.example:8443");
    expect(publicBaseUrl({ host: "host/path" })).toBeUndefined();
    expect(publicBaseUrl({ host: "host", "x-forwarded-proto": "file" })).toBeUndefined();
  });

  it("supports unauthenticated CORS preflight and exposes MCP session IDs", async () => {
    for (const path of ["/.well-known/oauth-authorization-server", "/oauth/token", "/oauth/register", "/mcp"]) {
      const res = await fetch(server.url + path, { method: "OPTIONS" });
      expect(res.status).toBe(204);
      expect(res.headers.get("access-control-allow-origin")).toBe("*");
      expect(res.headers.get("access-control-allow-methods")).toBe("GET, POST, DELETE, OPTIONS");
      expect(res.headers.get("access-control-allow-headers")).toBe(
        "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
      );
      expect(res.headers.get("access-control-expose-headers")).toBe("Mcp-Session-Id");
    }
  });

  it("registers only exact allowlisted hosts and persists private client metadata", async () => {
    const client_id = await register();
    expect(statSync(file("clients")).mode & 0o777).toBe(0o600);
    expect(JSON.parse(read("clients"))).toEqual([
      { client_id, client_name: "Test", redirect_uris: [redirect_uri], createdAt: expect.any(Number) },
    ]);
    const valid = ["https://openai.com", "https://a.b.openai.com/cb", "https://chatgpt.com",
      "https://app.chatgpt.com", "https://chatgpt.site", "https://app.chatgpt.site",
      "http://127.0.0.1:3456/cb", "http://localhost:3456/cb"];
    expect((await post("/oauth/register", { redirect_uris: valid })).status).toBe(201);
    for (const redirect_uris of [[], [...valid, redirect_uri], null, [42], redirect_uri,
      ...["https://evil.example.com", "http://chatgpt.com", "https://chatgpt.com.evil.example",
        "https://evilchatgpt.com", "https://evil.example@chatgpt.com", "http://localhost.example",
        "http://127.1", "http://127.0.0.2", "http://[::1]", "https://localhost", "https://chatgpt.site/#x",
        "https:chatgpt.com", "not a URL"].map(uri => [redirect_uri, uri])]) {
      expect((await post("/oauth/register", { redirect_uris })).status).toBe(400);
    }
    expect(JSON.parse(read("clients"))).toHaveLength(2);
  });

  it("denies closed, expired and corrupt arms and validates requests before consuming a fresh arm", async () => {
    const client = await register();
    const closed = async () => {
      const res = await authorize(client);
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: "access_denied", error_description: "OAuth pairing window is closed." });
    };
    await closed();
    arm(Date.now() - 1);
    await closed();
    writeFileSync(file("arm"), "{");
    await closed();
    arm();
    const invalidRequests: Record<string, string>[] = [
      { client_id: "unknown" }, { redirect_uri: redirect_uri + "1" }, { response_type: "token" },
      { code_challenge_method: "plain" }, { code_challenge: "" }, { code_challenge: "short" },
      { scope: "admin" }, { resource: "https://example.com/mcp" },
    ];
    for (const overrides of invalidRequests) {
      expect((await authorize(client, overrides)).status).toBe(400);
    }
    const responses = await Promise.all([authorize(client), authorize(client)]);
    expect(responses.map(r => r.status).sort()).toEqual([302, 403]);
    await closed();
  });

  it("consumes a code on failed PKCE or binding checks and rejects expired codes", async () => {
    const client = await register();
    for (const bad of [{ code_verifier: "b".repeat(64) }, { client_id: "wrong" }, { redirect_uri: redirect_uri + "x" }]) {
      const fields = await issue(client);
      expect((await form({ ...fields, ...bad })).status).toBe(400);
      expect((await form(fields)).status).toBe(400);
      expect((await authorize(client)).status).toBe(403);
    }
    const fields = await issue(client);
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 120_000);
    expect((await form(fields)).status).toBe(400);
    expect(existsSync(file("tokens"))).toBe(false);
  });

  it("mints digest-only tokens, authenticates MCP across restart and rotates both tokens once", async () => {
    const client_id = await register();
    const fields = await issue(client_id);
    const response = await form(fields);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const pair = await response.json() as Tokens;
    expect(pair).toMatchObject({ token_type: "Bearer", expires_in: 2592000, scope: scopes.join(" ") });
    expect((await form(fields)).status).toBe(400);
    expect((await authorize(client_id)).status).toBe(403);
    expect(statSync(file("tokens")).mode & 0o777).toBe(0o600);
    for (const secret of [pair.access_token, pair.refresh_token]) {
      expect(/^[0-9a-f]{64}$/.test(secret)).toBe(true);
      expect(read("tokens").includes(secret)).toBe(false);
      expect(read("tokens").includes(hash(secret).digest("hex"))).toBe(true);
    }
    await server.close();
    await start();
    const init = await rpc(pair.access_token, "initialize");
    expect(init.status).toBe(200);
    expect(init.headers.get("access-control-expose-headers")).toBe("Mcp-Session-Id");
    const session = init.headers.get("mcp-session-id")!;
    expect(session).toBeTruthy();
    const list = await rpc(pair.access_token, "tools/list", {}, session);
    expect(list.status).toBe(200);
    expect(list.headers.get("mcp-session-id")).toBe(session);
    expect((await list.json() as { result: { tools: unknown[] } }).result.tools).toHaveLength(5);
    expect((await rpc(pair.refresh_token, "ping")).status).toBe(401);
    for (const key of [staticToken, pair.access_token]) {
      expect((await fetch(server.url + "/mcp/" + key)).status).toBe(200);
    }

    const refresh = { grant_type: "refresh_token", refresh_token: pair.refresh_token, client_id };
    expect((await form({ ...refresh, client_id: "other" })).status).toBe(400);
    const responses = await Promise.all([post("/oauth/token", refresh), post("/oauth/token", refresh)]);
    expect(responses.map(r => r.status).sort()).toEqual([200, 400]);
    const next = await responses.find(r => r.ok)!.json() as Tokens;
    expect(next.refresh_token !== pair.refresh_token).toBe(true);
    expect(next.access_token !== pair.access_token).toBe(true);
    expect((await rpc(pair.access_token, "ping")).status).toBe(401);
    expect((await rpc(next.access_token, "ping")).status).toBe(200);
    expect((await form(refresh)).status).toBe(400);
    expect((await form({ ...refresh, refresh_token: next.refresh_token })).status).toBe(200);
  });

  it("preserves a registered read-only scope when authorization omits scope", async () => {
    const response = await post("/oauth/register", { redirect_uris: [redirect_uri], scope: "research:read" });
    const { client_id } = await response.json() as { client_id: string };
    arm();
    expect((await authorize(client_id)).status).toBe(400);
    const params = new URLSearchParams({
      client_id, redirect_uri, response_type: "code", code_challenge: challenge, code_challenge_method: "S256",
    });
    const res = await fetch(server.url + "/oauth/authorize?" + params, { redirect: "manual" });
    expect(res.status).toBe(302);
    const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
    const grant = await form({ grant_type: "authorization_code", client_id, redirect_uri, code, code_verifier: verifier });
    expect(grant.status).toBe(200);
    expect((await grant.json() as Tokens).scope).toBe("research:read");
  });

  it("binds explicit MCP resource indicators through exchange, refresh and bearer checks", async () => {
    const client_id = await register();
    arm();
    const resource = server.url + "/mcp";
    const response = await authorize(client_id, { resource });
    expect(response.status).toBe(302);
    const code = new URL(response.headers.get("location")!).searchParams.get("code")!;
    const exchange = await form({ client_id, grant_type: "authorization_code", code, redirect_uri,
      code_verifier: verifier, resource });
    expect(exchange.status).toBe(200);
    const pair = await exchange.json() as Tokens;
    const other = { "X-Forwarded-Host": "different.trycloudflare.com" };
    expect((await rpc(pair.access_token, "ping")).status).toBe(200);
    const wrongHost = await fetch(resource, {
      headers: { ...other, Authorization: `Bearer ${pair.access_token}` },
    });
    expect(wrongHost.status).toBe(401);
    const refresh = { grant_type: "refresh_token", client_id, refresh_token: pair.refresh_token };
    expect((await post("/oauth/token", refresh, other)).status).toBe(400);
    expect((await form(refresh)).status).toBe(200);
  });

  it("rejects malformed requests and fails closed on corrupt state", async () => {
    const malformed = await fetch(server.url + "/oauth/token", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{",
    });
    expect(malformed.status).toBe(400);
    const repeated = new URLSearchParams("grant_type=refresh_token&grant_type=authorization_code");
    expect((await fetch(server.url + "/oauth/token", { method: "POST", body: repeated })).status).toBe(400);
    expect((await post("/oauth/token", { grant_type: "password" })).status).toBe(400);
    writeFileSync(file("tokens"), "{");
    expect((await rpc("f".repeat(64), "ping")).status).toBe(401);
    expect((await rpc(staticToken, "ping")).status).toBe(200);
    expect(read("tokens")).toBe("{");
  });

  it("enforces access and refresh lifetimes and prevents scope escalation", async () => {
    const client_id = await register();
    const fields = await issue(client_id, "research:read");
    const pair = await (await post("/oauth/token", fields)).json() as Tokens;
    const refresh = { grant_type: "refresh_token", refresh_token: pair.refresh_token, client_id };
    expect((await rpc(pair.access_token, "tools/call", { name: "lab_submit_scan" })).status).toBe(403);
    expect((await form({ ...refresh, scope: scopes.join(" ") })).status).toBe(400);
    const now = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(now + 30 * day);
    expect((await rpc(pair.access_token, "ping")).status).toBe(401);
    clock.mockReturnValue(now + 90 * day);
    expect((await form(refresh)).status).toBe(400);
  });
});

it("arms the default path in an isolated home for three minutes with private permissions", () => {
  const home = mkdtempSync(join(tmpdir(), "broker-arm-"));
  try {
    const before = Date.now();
    execFileSync("./scripts/arm-oauth.sh", { env: { HOME: home, PATH: process.env.PATH } });
    const path = join(home, ".config", "colab-research-broker", "oauth-arm.json");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    const { expiresAt } = JSON.parse(readFileSync(path, "utf8"));
    expect(expiresAt).toBeGreaterThanOrEqual(before + 180_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + 180_000);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

it("redacts mixed-case hexadecimal path credentials without changing plain MCP URLs", () => {
  expect(redactSecrets(`https://host/mcp/${"aB12".repeat(8)}?x=1 /mcp/${staticToken} /mcp`))
    .toBe("https://host/mcp/REDACTED_PATH_TOKEN?x=1 /mcp/REDACTED_PATH_TOKEN /mcp");
});
