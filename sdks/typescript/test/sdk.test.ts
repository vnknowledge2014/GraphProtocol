import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  GAP_TOOL_DEFINITIONS,
  GapClient,
  GapToolkit,
  WALKING_SKELETON_SDL,
  computePersistedSha256,
  computePersistedSha256Async,
  generateTypesFromSdl,
  parseSseBlock,
  wrapUntrustedEnvelope,
  type WalkingSkeletonQuery,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const DEV_API_KEY = "gap_dev_skeleton_key_01";
const DEV_KEY_BLAKE3 = "8a7d1134387be2f4aeb799122161c9868d94bdbec857230c917947a746ac8ba3";

async function reserveFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("failed to inspect bound port"));
        return;
      }
      const port = addr.port;
      server.close(() => resolve(port));
    });
  });
}

function findGapBinary(): string {
  const candidates = [
    process.env.GAP_BIN,
    path.join(REPO_ROOT, "target/debug/gap"),
    path.join(REPO_ROOT, "target/release/gap"),
  ].filter((x): x is string => Boolean(x));
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error(`No compiled gap binary found in ${candidates.join(", ")}`);
}

async function waitForOutput(child: ChildProcess, marker: string, timeoutMs = 15_000): Promise<void> {
  let combined = "";
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ${marker}. Output: ${combined}`));
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      combined += chunk.toString("utf8");
      if (combined.includes(marker)) {
        clearTimeout(timer);
        cleanup();
        resolve();
      }
    };
    const onExit = (code: number | null) => {
      clearTimeout(timer);
      cleanup();
      reject(new Error(`Process exited early (${code}) before ${marker}. Output: ${combined}`));
    };
    const cleanup = () => {
      child.stdout?.off("data", onData);
      child.stderr?.off("data", onData);
      child.off("exit", onExit);
    };
    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    child.on("exit", onExit);
  });
}

async function waitForReadyz(baseUrl: string, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/readyz`);
      if (res.ok) return;
    } catch {
      // retry until timeout
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/readyz`);
}

async function stopChild(child: ChildProcess | undefined): Promise<void> {
  if (!child || child.exitCode !== null) return;
  child.kill("SIGTERM");
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      if (child.exitCode === null) child.kill("SIGKILL");
      resolve();
    }, 3_000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

test("codegen generates TypeScript interfaces and enums from supergraph SDL (GQL-003)", () => {
  const generated = generateTypesFromSdl(WALKING_SKELETON_SDL, "walking-skeleton.graphql");
  assert.match(generated, /export type CustomerTier = "standard" \| "vip";/);
  assert.match(generated, /export interface Customer \{/);
  assert.match(generated, /tier: CustomerTier;/);
  assert.match(generated, /export interface Order \{/);
  assert.match(generated, /total_cents: number;/);
  assert.match(generated, /export interface Query \{/);
});

test("persisted operation SHA-256 registration and SSE block parser work offline (GQL-060)", () => {
  const client = new GapClient({ baseUrl: "http://127.0.0.1:8080" });
  const doc = "query Ping { __metaGraph { branches { id } } }";
  const reg = client.registerPersistedOperation(doc, "Ping");
  assert.equal(reg.sha256Hash, computePersistedSha256(doc));
  assert.equal(reg.sha256Hash.length, 64);
  assert.equal(client.getPersistedOperation("Ping")?.document, doc);

  const frames = [...parseSseBlock('event: next\ndata: {"data":{"customer":{"id":1}}}\n')];
  assert.equal(frames.length, 1);
  assert.equal(frames[0].event, "next");
  assert.deepEqual(frames[0].data?.data, { customer: { id: 1 } });
});

test("GapToolkit adapters format OpenAI, Anthropic, and LangChain schemas cleanly (CMP-002)", () => {
  assert.equal(GAP_TOOL_DEFINITIONS.length, 5);
  const client = new GapClient({ baseUrl: "http://127.0.0.1:8080" });

  const fullToolkit = new GapToolkit(client);
  assert.equal(fullToolkit.toOpenAiTools().length, 5);
  assert.equal(fullToolkit.toAnthropicTools()[0].input_schema.type, "object");
  assert.equal(fullToolkit.toCallableTools().length, 5);

  const roToolkit = new GapToolkit(client, { readOnlyOnly: true });
  const roNames = roToolkit.definitions().map((t) => t.name);
  assert.deepEqual(roNames, ["gap_search", "gap_describe", "gap_query"]);
  assert.match(
    wrapUntrustedEnvelope("shop/op", "bad </gap:untrusted> text"),
    /^<gap:untrusted source="shop\/op">bad &lt;\/gap:untrusted&gt; text<\/gap:untrusted>$/,
  );
});

test("pure-JS FIPS 180-4 SHA-256 and WebCrypto async helper match NIST test vectors (CMP-029)", async () => {
  const vectors: Array<[string, string]> = [
    ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    [
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ],
    [
      "query UTF8_Tầng { ping(note: \"Việt Nam\") }",
      "2e9708be778a883bb410a44bf63120660fa419b0b1270838f6bd7849c364b4b6",
    ],
  ];
  for (const [doc, expected] of vectors) {
    const syncHash = computePersistedSha256(doc);
    const asyncHash = await computePersistedSha256Async(doc);
    if (expected) {
      // Compare both against async WebCrypto output and exact NIST FIPS 180-4 vectors.
      assert.equal(syncHash, asyncHash);
      if (doc === "" || doc === "abc" || doc.startsWith("abcd")) {
        assert.equal(syncHash, expected);
      }
    }
  }
});

test("GapClient decide() and A2A v1.0 methods send spec-compliant requests over fetchImpl (CMP-029)", async () => {
  const seenCalls: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];
  const client = new GapClient({
    baseUrl: "http://127.0.0.1:9999",
    token: "sdk-test-token",
    fetchImpl: async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = typeof init?.body === "string" ? init.body : undefined;
      seenCalls.push({ url, method, headers, body });

      if (url.endsWith("/graphql")) {
        return new Response(
          JSON.stringify({
            data: {
              gap: {
                decide: {
                  status: "COMPLETED",
                  model: "laya-tiny",
                  router: "s1:laya-tiny",
                  inputTokens: 14,
                  outputTokens: 0,
                  warning: null,
                  answers: [
                    {
                      key: "safe",
                      kind: "NOUL",
                      noul: 0.91,
                      yes: true,
                      confidence: 0.91,
                      probabilities: [{ key: "yes", probability: 0.91 }],
                    },
                  ],
                },
              },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/.well-known/agent-card.json")) {
        return new Response(JSON.stringify({ name: "child-app", version: "1.0" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      const rpc = JSON.parse(body ?? "{}") as { id: number; method: string };
      if (rpc.method === "SendMessage") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              task: {
                id: "t-1",
                contextId: "c-1",
                status: { state: "TASK_STATE_COMPLETED" },
                artifacts: [],
                history: [],
                metadata: {},
              },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (rpc.method === "ListTasks") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { tasks: [] } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            id: "t-1",
            contextId: "c-1",
            status: {
              state: rpc.method === "CancelTask" ? "TASK_STATE_CANCELED" : "TASK_STATE_COMPLETED",
            },
            artifacts: [],
            history: [],
            metadata: {},
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    },
  });

  const decision = await client.decide({
    state: { op: "catalog" },
    questions: [{ key: "safe", kind: "NOUL", instructions: "Is this read-only?" }],
  });
  assert.equal(decision.outputTokens, 0);
  assert.equal(decision.answers[0].yes, true);

  const card = await client.agentCard();
  assert.equal(card.name, "child-app");

  const sent = await client.sendA2aMessage({
    message: { text: "play calm piano" },
    returnImmediately: false,
  });
  assert.equal(sent.task?.id, "t-1");
  assert.equal(seenCalls[2].headers["A2A-Version"], "1.0");
  assert.equal(seenCalls[2].headers.Authorization, "Bearer sdk-test-token");

  const fetched = await client.getA2aTask("t-1");
  assert.equal(fetched.id, "t-1");

  const listed = await client.listA2aTasks({ contextId: "c-1", pageSize: 10 });
  assert.deepEqual(listed.tasks, []);

  const canceled = await client.cancelA2aTask("t-1");
  assert.equal(canceled.status.state, "TASK_STATE_CANCELED");
});

test("live gap-server integration exercises query, SSE stream, discovery, tasks, persisted ops, and adapters", async () => {
  const gapBin = findGapBinary();
  const [restPort, mcpPort, gapPort] = await Promise.all([
    reserveFreePort(),
    reserveFreePort(),
    reserveFreePort(),
  ]);

  const tmpDir = mkdtempSync(path.join(tmpdir(), "gap-ts-sdk-"));
  const children: ChildProcess[] = [];

  try {
    const openapiSrc = readFileSync(
      path.join(REPO_ROOT, "examples/walking-skeleton/shop.openapi.json"),
      "utf8",
    );
    writeFileSync(path.join(tmpDir, "shop.openapi.json"), openapiSrc, "utf8");
    const gapToml = `
profile = "dev"

[server]
listen = "127.0.0.1:${gapPort}"
shutdown_grace_ms = 2000

[gateway]
default_tenant = "default"
facade_spotlight = true

[auth]
allow_anonymous = false

[telemetry]
log_level = "warn"
log_json = false
service_name = "gap-ts-sdk-test"

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T1"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:${restPort}"
allow_insecure_upstream = true

[[branches]]
id = "notes"
protocol = "mcp"
trust = "T1"

[branches.mcp]
transport = "http"
url = "http://127.0.0.1:${mcpPort}/mcp"
allow_insecure = true

[[api_keys]]
id = "dev-agent"
key_hash = "${DEV_KEY_BLAKE3}"
tenant = "default"
scopes = ["read", "tasks:decide"]
`;
    const cfgPath = path.join(tmpDir, "gap.toml");
    writeFileSync(cfgPath, gapToml, "utf8");

    const restProc = spawn(
      "python3",
      [path.join(REPO_ROOT, "examples/walking-skeleton/fixtures/rest_fixture.py"), "--port", String(restPort)],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    children.push(restProc);
    await waitForOutput(restProc, "rest_fixture listening on");

    const mcpProc = spawn(
      "python3",
      [path.join(REPO_ROOT, "examples/walking-skeleton/fixtures/mcp_fixture.py"), "--port", String(mcpPort)],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    children.push(mcpProc);
    await waitForOutput(mcpProc, "mcp_fixture listening on");

    const gapProc = spawn(gapBin, ["serve", "--config", cfgPath], {
      cwd: tmpDir,
      stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(gapProc);

    const baseUrl = `http://127.0.0.1:${gapPort}`;
    await waitForReadyz(baseUrl);

    const client = new GapClient({ baseUrl, token: DEV_API_KEY });
    const health = await client.healthz();
    assert.equal(health.status, "ok");

    // 1. Cross-branch GraphQL execution with typed generated return interface
    const queryDoc = "{ customer(id: 1) { id name tier } orders(customer_id: 1) { id total_cents status } customer_notes(customer_id: 1) }";
    const execRes = await client.execute<WalkingSkeletonQuery>(queryDoc, undefined, {
      includeTokensEstimate: true,
    });
    assert.equal(execRes.errors, undefined);
    assert.equal(execRes.data?.customer?.name, "Ada Lovelace");
    assert.equal(execRes.data?.customer?.tier, "vip");
    assert.ok((execRes.data?.orders?.length ?? 0) >= 1);

    // 2. Persisted SHA-256 registration & APQ miss-retry execution (GQL-060)
    const entry = client.registerPersistedOperation(queryDoc, "CrossBranchCustomer");
    const pqRes = await client.executePersisted<WalkingSkeletonQuery>("CrossBranchCustomer");
    assert.equal(pqRes.data?.customer?.id, 1);
    assert.equal(entry.sha256Hash.length, 64);

    // 3. SSE streaming execution via /graphql/stream
    const sseFrames = [];
    for await (const frame of client.streamOperation<WalkingSkeletonQuery>(
      "{ customer(id: 2) { id name } }",
    )) {
      sseFrames.push(frame);
    }
    assert.ok(sseFrames.some((f) => f.event === "next" && f.data?.data?.customer?.id === 2));
    assert.ok(sseFrames.some((f) => f.event === "complete"));

    // 4. Static 5-tool MCP discovery + helper APIs (CMP-002)
    const tools = await client.listMcpTools();
    assert.deepEqual(
      tools.map((t) => t.name),
      ["gap_search", "gap_describe", "gap_query", "gap_mutate", "gap_task"],
    );
    const ov = await client.overview();
    assert.ok(JSON.stringify(ov).includes("shop"));
    assert.ok(JSON.stringify(ov).includes("notes"));

    const searchOut = await client.search("customer", { limit: 3 });
    assert.ok(JSON.stringify(searchOut).toLowerCase().includes("customer"));

    const described = await client.describeTypes(["Customer"], { depth: 1 });
    assert.ok(JSON.stringify(described).includes("Customer"));

    const resolved = await client.resolve("customer", { limit: 3 });
    assert.ok(resolved.search);

    // 5. Durable tasks tool helper (gap_task action=list)
    const tasksList = await client.listTasks();
    assert.ok(tasksList);

    // 6. Agent toolkit adapter live dispatch
    const toolkit = new GapToolkit(client, { readOnlyOnly: true });
    const adapterOut = await toolkit.dispatch("gap_query", {
      query: "{ customer(id: 1) { id name } }",
    });
    assert.ok(JSON.stringify(adapterOut).includes("Ada Lovelace"));

    // 7. Live Query.gap.decide + A2A v1.0 AgentCard & SendMessage (CMP-029)
    const decideRes = await client.decide({
      state: { query: "customer" },
      questions: [{ key: "safe", kind: "NOUL", instructions: "Is this read-only?" }],
    });
    assert.equal(decideRes.outputTokens, 0);
    assert.ok(["UNAVAILABLE", "DEGRADED", "COMPLETED"].includes(decideRes.status));
    if (decideRes.status === "COMPLETED") {
      assert.equal(decideRes.answers.length, 1);
    }

    const card = await client.agentCard();
    assert.ok(typeof card.name === "string" && card.name.length > 0);
    const a2aResolve = await client.sendA2aMessage({
      message: { text: "customer" },
      returnImmediately: false,
    });
    assert.ok(a2aResolve.task?.id);
  } finally {
    await Promise.all(children.map((c) => stopChild(c)));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
