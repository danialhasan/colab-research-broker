import { Effect, Layer } from "effect";
import { BrokerConfig, loadConfigFromEnv } from "./config.js";
import { buildLiveServicesLayer, startBrokerServer } from "./server.js";

async function main(): Promise<void> {
  const config = await Effect.runPromise(loadConfigFromEnv()).catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[colab-research-broker] startup failed: ${msg}\n`);
    process.exit(1);
  });

  const configLayer = Layer.succeed(BrokerConfig, config);
  const servicesLayer = buildLiveServicesLayer(configLayer);
  const running = await startBrokerServer(servicesLayer);

  process.stdout.write(
    `[colab-research-broker] listening on ${running.url} (endpoints: GET /health, POST|GET|DELETE /mcp; global_cu_cap=${config.globalCuCap} CU, per_job_cap=${config.perJobMaxCu} CU)\n`,
  );

  const shutdown = async (sig: string) => {
    process.stdout.write(`[colab-research-broker] received ${sig}, shutting down cleanly...\n`);
    await running.close();
    process.exit(0);
  };

  process.once("SIGINT", () => {
    void shutdown("SIGINT");
  });
  process.once("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
}

void main();
