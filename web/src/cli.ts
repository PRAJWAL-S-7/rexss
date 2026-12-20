import { RexssClient } from "./api.js";

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const url = args.find((a) => !a.startsWith("--"));
  if (!url) {
    console.error("Usage: node dist/cli.js <url> [--api http://127.0.0.1:8000] [--probe] [--deterministic]");
    process.exit(1);
  }
  const apiIdx = args.indexOf("--api");
  const apiBase = apiIdx >= 0 && args[apiIdx + 1] ? args[apiIdx + 1] : "http://127.0.0.1:8000";
  const client = new RexssClient(apiBase);

  const result = await client.runScan({
    url,
    allow_active_probe: args.includes("--probe"),
    deterministic_only: args.includes("--deterministic"),
  });
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.status === "completed" ? 0 : 1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
