import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname } from "node:path";
import { Exit, Layer, ManagedRuntime } from "effect";
import { verifyAuthorizationHeader } from "./auth.js";
import { BrokerConfig } from "./config.js";
import { ColabCliLive } from "./colab.js";
import { DossierReaderLive } from "./dossier.js";
import { BrokerLedgerLive } from "./ledger.js";
import { type BrokerServices, handleMcpHttpRequest } from "./mcp.js";
import { discovery, makeOAuth, publicBaseUrl } from "./oauth.js";
import { ScanRunnerLive } from "./runner.js";
import { RecipeVerifierLive } from "./verifier.js";

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB hard cap

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      if (total > MAX_BODY_BYTES) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        chunks.length = 0;
        rejectPromise(new Error("Request body too large."));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      resolvePromise(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", rejectPromise);
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  });
  res.end(payload);
}

export interface RunningBrokerServer {
  readonly server: Server;
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly close: () => Promise<void>;
}

export function buildLiveServicesLayer(
  configLayer: Layer.Layer<BrokerConfig, unknown, never>,
): Layer.Layer<BrokerServices, unknown, never> {
  const ledgerLayer = BrokerLedgerLive.pipe(Layer.provide(configLayer));
  const colabLayer = ColabCliLive.pipe(Layer.provide(configLayer));
  const verifierLayer = RecipeVerifierLive.pipe(Layer.provide(configLayer));
  const runnerLayer = ScanRunnerLive.pipe(
    Layer.provide(Layer.merge(configLayer, ledgerLayer)),
  );
  const dossierLayer = DossierReaderLive.pipe(
    Layer.provide(Layer.merge(configLayer, ledgerLayer)),
  );

  return Layer.mergeAll(
    configLayer,
    ledgerLayer,
    colabLayer,
    runnerLayer,
    dossierLayer,
    verifierLayer,
  );
}

export async function createBrokerServer(
  servicesLayer: Layer.Layer<BrokerServices, unknown, never>,
) {
  const runtime = ManagedRuntime.make(servicesLayer);
  const config = await runtime.runPromise(BrokerConfig);
  const oauth = makeOAuth(config.oauthStateDir ?? dirname(config.statePath));

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const method = (req.method ?? "GET").toUpperCase();

      // Unauthenticated liveness probe returning zero sensitive info.
      if (url.pathname === "/health" && method === "GET") {
        sendJson(res, 200, { ok: true });
        return;
      }

      const isMcpBase = url.pathname === "/mcp";
      const isMcpPathToken =
        url.pathname.startsWith("/mcp/") && !url.pathname.slice(5).includes("/");
      const isOAuth = url.pathname.startsWith("/oauth/");
      const isDiscovery = url.pathname.startsWith("/.well-known/");
      if (isMcpBase || isMcpPathToken || isDiscovery || isOAuth) {
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id");
        if (method === "OPTIONS") {
          res.writeHead(204, {
            "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
            "Access-Control-Allow-Headers":
              "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
          });
          res.end();
          return;
        }
      }

      const base = publicBaseUrl(req.headers);
      if (!base) {
        sendJson(res, 400, { error: "invalid_request" });
        return;
      }
      if (isDiscovery && method === "GET") {
        const metadata = discovery(url.pathname, base);
        if (metadata) {
          sendJson(res, 200, metadata);
          return;
        }
      }
      if (isOAuth) {
        let body = "";
        if (method === "POST") {
          try {
            body = await readRequestBody(req);
          } catch {
            sendJson(res, 413, { error: "invalid_request" });
            return;
          }
        }
        const reply = await runtime.runPromise(
          oauth.request(url, method, base, req.headers["content-type"], body),
        );
        if ("location" in reply) {
          res.writeHead(302, {
            Location: reply.location,
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
          });
          res.end();
        } else {
          sendJson(res, reply.status, reply.body);
        }
        return;
      }

      if (isMcpBase || isMcpPathToken) {
        let candidateAuthHeader = req.headers.authorization;
        if (!candidateAuthHeader && isMcpPathToken) {
          try {
            candidateAuthHeader = `Bearer ${decodeURIComponent(url.pathname.slice(5))}`;
          } catch {
            // Treat malformed path credentials as missing.
          }
        }
        const authExit = await runtime.runPromiseExit(
          verifyAuthorizationHeader(candidateAuthHeader, config.authToken, token =>
            oauth.accessScopes(token, base)),
        );
        if (Exit.isFailure(authExit)) {
          sendJson(
            res,
            401,
            { error: "Unauthorized" },
            {
              "WWW-Authenticate": `Bearer realm="colab-research-broker", resource_metadata="${base}/.well-known/oauth-protected-resource"`,
            },
          );
          return;
        }

        let rawBody: string | undefined;
        if (method === "POST") {
          try {
            rawBody = await readRequestBody(req);
          } catch {
            sendJson(res, 413, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32600, message: "Request body exceeds 1 MB limit." },
            });
            return;
          }
        }

        const acceptHeader =
          typeof req.headers.accept === "string" ? req.headers.accept : undefined;
        const sessionHeader =
          typeof req.headers["mcp-session-id"] === "string"
            ? req.headers["mcp-session-id"]
            : undefined;

        const mcpRes = await runtime.runPromise(
          handleMcpHttpRequest({
            method,
            scopes: authExit.value,
            acceptHeader,
            sessionIdHeader: sessionHeader,
            rawBody,
          }),
        );

        res.writeHead(mcpRes.status, {
          "X-Content-Type-Options": "nosniff",
          ...mcpRes.headers,
        });
        res.end(mcpRes.body ?? undefined);
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch {
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal server error" });
      } else {
        res.end();
      }
    }
  });

  server.requestTimeout = 35_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 10_000;

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    await new Promise<void>((resolveClose) => {
      server.close(() => resolveClose());
    });
    await runtime.dispose();
  };

  return { server, host: config.host, port: config.port, close };
}

export async function startBrokerServer(
  servicesLayer: Layer.Layer<BrokerServices, unknown, never>,
): Promise<RunningBrokerServer> {
  const { server, host, port, close } = await createBrokerServer(servicesLayer);
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => {
        server.off("error", reject);
        resolve();
      });
    });
  } catch (error) {
    await close();
    throw error;
  }

  const { address: boundHost, port: boundPort } = server.address() as AddressInfo;
  return {
    server,
    host: boundHost,
    port: boundPort,
    url: `http://${boundHost}:${boundPort}`,
    close,
  };
}
