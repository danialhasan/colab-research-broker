import { request, type Server } from "node:http";
import { createBrokerServer, startBrokerServer, type RunningBrokerServer } from "../src/server.js";

const inProcess = new Map<string, Server>();

// Keep real loopback coverage wherever permitted. Sandboxed runs can exercise the
// same Node HTTP parser and broker handlers over paired streams without a listener.
export async function startTestBroker(
  layer: Parameters<typeof startBrokerServer>[0],
): Promise<RunningBrokerServer> {
  try {
    return await startBrokerServer(layer);
  } catch (error) {
    const { code, syscall } = error as NodeJS.ErrnoException;
    if (code !== "EPERM" || syscall !== "listen") throw error;
  }

  const broker = await createBrokerServer(layer);
  const url = `http://broker-${crypto.randomUUID()}.invalid`;
  inProcess.set(url, broker.server);
  return {
    ...broker,
    url,
    async close() {
      inProcess.delete(url);
      await broker.close();
    },
  };
}

export async function brokerFetch(url: string, init?: RequestInit): Promise<Response> {
  const server = inProcess.get(new URL(url).origin);
  if (!server) return fetch(url, init);

  const { duplexPair } = await import("node:stream");
  const [client, peer] = duplexPair();
  const input = new Request(url, init);
  const body = Buffer.from(await input.arrayBuffer());
  server.emit("connection", peer);
  return new Promise((resolve, reject) => {
    const req = request(url, {
      createConnection: () => client,
      method: input.method,
      headers: { ...Object.fromEntries(input.headers), connection: "close" },
    }, res => {
      const chunks: Buffer[] = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("error", reject);
      res.on("end", () => {
        resolve(new Response(chunks.length ? Buffer.concat(chunks) : null, {
          status: res.statusCode,
          headers: res.headers as Record<string, string>,
        }));
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}
