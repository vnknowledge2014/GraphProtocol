import {
  A2A_PROTOCOL_VERSION,
  GAP_MCP_PROTOCOL_VERSION,
  GapSdkError,
  type A2aAgentCard,
  type A2aListTasksOptions,
  type A2aListTasksResult,
  type A2aMessage,
  type A2aRequestOptions,
  type A2aSendMessageParams,
  type A2aSendMessageResult,
  type A2aTask,
  type DecideInput,
  type DecisionBatch,
  type ExecuteOptions,
  type GapClientOptions,
  type GapDescribeTypesOptions,
  type GapSearchOptions,
  type GapTaskArgs,
  type GraphqlResponse,
  type McpToolCallResult,
  type McpToolDefinition,
  type PersistedOperationEntry,
  type SseEventFrame,
  type TaskDecision,
  type TaskRecord,
} from "./types.ts";

const TERMINAL_TASK_STATES = new Set(["completed", "failed", "canceled", "rejected"]);

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function sha256HexBytes(bytes: Uint8Array): string {
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  const bitLen = bytes.length * 8;
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x1_0000_0000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) | 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) | 0;
    }

    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
    h5 = (h5 + f) | 0;
    h6 = (h6 + g) | 0;
    h7 = (h7 + h) | 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => (word >>> 0).toString(16).padStart(8, "0"))
    .join("");
}

const UTF8_ENCODER = new TextEncoder();

/**
 * Computes lowercase hex SHA-256 of a GAP-QL document synchronously using pure JS (`FIPS 180-4`),
 * with zero Node-only runtime imports so the SDK runs cleanly in browsers, Deno, Workers, and Node.
 */
export function computePersistedSha256(document: string): string {
  return sha256HexBytes(UTF8_ENCODER.encode(document));
}

/**
 * Computes lowercase hex SHA-256 asynchronously via WebCrypto `SubtleCrypto` when present,
 * falling back to pure-JS FIPS 180-4 SHA-256 when `crypto.subtle` is unavailable (`CMP-029`).
 */
export async function computePersistedSha256Async(document: string): Promise<string> {
  const bytes = UTF8_ENCODER.encode(document);
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const digest = await subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256HexBytes(bytes);
}

export function* parseSseBlock(rawBlock: string): Generator<SseEventFrame, void, void> {
  const trimmed = rawBlock.trim();
  if (!trimmed) return;
  let eventName = "message";
  const dataLines: string[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    if (line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") eventName = value;
    else if (field === "data") dataLines.push(value);
  }
  const rawData = dataLines.join("\n");
  let parsed: GraphqlResponse | null | undefined = undefined;
  if (rawData.length > 0) {
    try {
      parsed = JSON.parse(rawData) as GraphqlResponse;
    } catch {
      parsed = null;
    }
  }
  yield { event: eventName, data: parsed, rawData };
}

export class GapClient {
  readonly baseUrl: string;
  private readonly token?: string;
  private readonly protocolVersion: string;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof fetch;
  private readonly persistedByHash = new Map<string, PersistedOperationEntry>();
  private readonly persistedByName = new Map<string, PersistedOperationEntry>();
  private rpcCounter = 0;

  constructor(options: GapClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.token = options.token;
    this.protocolVersion = options.protocolVersion ?? GAP_MCP_PROTOCOL_VERSION;
    this.defaultHeaders = { ...(options.defaultHeaders ?? {}) };
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  private buildHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {
      ...this.defaultHeaders,
      ...(extra ?? {}),
    };
    if (this.token && !headers.authorization && !headers.Authorization) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    return headers;
  }

  private nextRpcId(): number {
    this.rpcCounter += 1;
    return this.rpcCounter;
  }

  async healthz(signal?: AbortSignal): Promise<{ status: string }> {
    const res = await this.fetchImpl(`${this.baseUrl}/healthz`, {
      headers: this.buildHeaders(),
      signal,
    });
    if (!res.ok) {
      throw new GapSdkError(`healthz returned HTTP ${res.status}`, { status: res.status });
    }
    return (await res.json()) as { status: string };
  }

  async readyz(signal?: AbortSignal): Promise<{ status: string; generation?: number }> {
    const res = await this.fetchImpl(`${this.baseUrl}/readyz`, {
      headers: this.buildHeaders(),
      signal,
    });
    if (!res.ok) {
      throw new GapSdkError(`readyz returned HTTP ${res.status}`, { status: res.status });
    }
    return (await res.json()) as { status: string; generation?: number };
  }

  async execute<
    TData = Record<string, unknown>,
    TVariables extends Record<string, unknown> = Record<string, unknown>,
  >(
    query: string,
    variables?: TVariables,
    options?: ExecuteOptions,
  ): Promise<GraphqlResponse<TData>> {
    return this.postGraphql<TData>({
      query,
      variables,
      operationName: options?.operationName,
      extensions: this.buildGapExtensions(options),
    }, options);
  }

  registerPersistedOperation(document: string, name?: string): PersistedOperationEntry {
    const sha256Hash = computePersistedSha256(document);
    const entry: PersistedOperationEntry = { name, sha256Hash, document };
    this.persistedByHash.set(sha256Hash, entry);
    if (name) {
      this.persistedByName.set(name, entry);
    }
    return entry;
  }

  getPersistedOperation(nameOrHash: string): PersistedOperationEntry | undefined {
    return this.persistedByHash.get(nameOrHash) ?? this.persistedByName.get(nameOrHash);
  }

  async executePersisted<
    TData = Record<string, unknown>,
    TVariables extends Record<string, unknown> = Record<string, unknown>,
  >(
    nameOrSha256: string,
    variables?: TVariables,
    options?: ExecuteOptions & { includeQueryOnMiss?: boolean },
  ): Promise<GraphqlResponse<TData>> {
    const local = this.getPersistedOperation(nameOrSha256);
    const sha256Hash = local?.sha256Hash ?? nameOrSha256;
    const baseExt = this.buildGapExtensions(options) ?? {};
    const ext = {
      ...baseExt,
      persistedQuery: { version: 1 as const, sha256Hash },
    };

    const firstTry = await this.postGraphql<TData>(
      {
        variables,
        operationName: options?.operationName,
        extensions: ext,
      },
      options,
      { allowErrorStatus: Boolean(local && (options?.includeQueryOnMiss ?? true)) },
    );

    if (
      firstTry.errors?.length &&
      local &&
      (options?.includeQueryOnMiss ?? true)
    ) {
      return this.postGraphql<TData>(
        {
          query: local.document,
          variables,
          operationName: options?.operationName,
          extensions: ext,
        },
        options,
      );
    }
    return firstTry;
  }

  async *streamOperation<
    TData = Record<string, unknown>,
    TVariables extends Record<string, unknown> = Record<string, unknown>,
  >(
    query: string,
    variables?: TVariables,
    options?: ExecuteOptions,
  ): AsyncGenerator<SseEventFrame<TData>, void, void> {
    const res = await this.fetchImpl(`${this.baseUrl}/graphql/stream`, {
      method: "POST",
      headers: this.buildHeaders({
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        ...(options?.headers ?? {}),
      }),
      body: JSON.stringify({
        query,
        variables,
        operationName: options?.operationName,
        extensions: this.buildGapExtensions(options),
      }),
      signal: options?.signal,
    });
    if (!res.ok) {
      const body = await res.text();
      throw new GapSdkError(`streamOperation HTTP ${res.status}: ${body}`, {
        status: res.status,
      });
    }
    if (!res.body) {
      throw new GapSdkError("SSE response body missing");
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
      let sep = buffer.indexOf("\n\n");
      while (sep !== -1) {
        const block = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        for (const frame of parseSseBlock(block)) {
          yield frame as SseEventFrame<TData>;
        }
        sep = buffer.indexOf("\n\n");
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      for (const frame of parseSseBlock(buffer)) {
        yield frame as SseEventFrame<TData>;
      }
    }
  }

  async listMcpTools(signal?: AbortSignal): Promise<McpToolDefinition[]> {
    const result = await this.postMcp<{ tools: McpToolDefinition[] }>(
      "tools/list",
      {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": this.protocolVersion,
          "io.modelcontextprotocol/clientCapabilities": {},
        },
      },
      undefined,
      signal,
    );
    return result.tools ?? [];
  }

  async callMcpTool<TStructured = Record<string, unknown>>(
    name: string,
    args: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<McpToolCallResult<TStructured>> {
    return this.postMcp<McpToolCallResult<TStructured>>(
      "tools/call",
      {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": this.protocolVersion,
          "io.modelcontextprotocol/clientCapabilities": {},
        },
        name,
        arguments: args,
      },
      name,
      signal,
    );
  }

  async overview<T = Record<string, unknown>>(signal?: AbortSignal): Promise<T> {
    const res = await this.callMcpTool<T>("gap_describe", { overview: true }, signal);
    return (res.structuredContent ?? res) as T;
  }

  async describeTypes<T = Record<string, unknown>>(
    types: string[],
    options?: GapDescribeTypesOptions,
  ): Promise<T> {
    const args: Record<string, unknown> = { types };
    if (options?.depth !== undefined) args.depth = options.depth;
    const res = await this.callMcpTool<T>("gap_describe", args, options?.signal);
    return (res.structuredContent ?? res) as T;
  }

  async listOperations<T = Record<string, unknown>>(signal?: AbortSignal): Promise<T> {
    const res = await this.callMcpTool<T>("gap_describe", { operations: true }, signal);
    return (res.structuredContent ?? res) as T;
  }

  async search<T = Record<string, unknown>>(
    query: string,
    options?: GapSearchOptions,
  ): Promise<T> {
    const args: Record<string, unknown> = { query };
    if (options?.kinds) args.kinds = options.kinds;
    if (options?.limit !== undefined) args.limit = options.limit;
    if (options?.budgetTokens !== undefined) args.budget_tokens = options.budgetTokens;
    const res = await this.callMcpTool<T>("gap_search", args, options?.signal);
    return (res.structuredContent ?? res) as T;
  }

  async resolve(
    intent: string,
    options?: { limit?: number; depth?: number; signal?: AbortSignal },
  ): Promise<{ search: Record<string, unknown>; described?: Record<string, unknown> }> {
    const searchRes = await this.search(intent, {
      limit: options?.limit ?? 5,
      signal: options?.signal,
    });
    const hits = extractCandidateTypeNames(searchRes);
    if (hits.length === 0) {
      return { search: searchRes };
    }
    const described = await this.describeTypes(hits.slice(0, options?.limit ?? 5), {
      depth: options?.depth ?? 1,
      signal: options?.signal,
    });
    return { search: searchRes, described };
  }

  async task<T = Record<string, unknown>>(args: GapTaskArgs, signal?: AbortSignal): Promise<T> {
    const res = await this.callMcpTool<T>("gap_task", { ...args }, signal);
    return (res.structuredContent ?? res) as T;
  }

  async getTask(id: string, signal?: AbortSignal): Promise<TaskRecord> {
    return this.task<TaskRecord>({ action: "get", id }, signal);
  }

  async listTasks(signal?: AbortSignal): Promise<Record<string, unknown>> {
    return this.task({ action: "list" }, signal);
  }

  async cancelTask(id: string, signal?: AbortSignal): Promise<TaskRecord> {
    return this.task<TaskRecord>({ action: "cancel", id }, signal);
  }

  async decideTask(
    id: string,
    decision: TaskDecision,
    note?: string,
    signal?: AbortSignal,
  ): Promise<TaskRecord> {
    return this.task<TaskRecord>({ action: "decide", id, decision, note }, signal);
  }

  async pollTask(
    id: string,
    options?: { intervalMs?: number; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<TaskRecord> {
    const intervalMs = options?.intervalMs ?? 200;
    const timeoutMs = options?.timeoutMs ?? 30_000;
    const started = Date.now();
    while (true) {
      const current = await this.getTask(id, options?.signal);
      const state = extractTaskState(current);
      if (state && TERMINAL_TASK_STATES.has(state.toLowerCase())) {
        return current;
      }
      if (Date.now() - started >= timeoutMs) {
        throw new GapSdkError(`Timed out polling task ${id} after ${timeoutMs}ms`, {
          code: "GAP_TASK_POLL_TIMEOUT",
          details: current,
        });
      }
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }

  private buildGapExtensions(options?: ExecuteOptions): Record<string, unknown> | undefined {
    const gap: Record<string, unknown> = {};
    if (options?.deadlineMs !== undefined) gap.deadlineMs = options.deadlineMs;
    if (options?.budget !== undefined) gap.budget = options.budget;
    if (options?.includeTokensEstimate !== undefined) {
      gap.includeTokensEstimate = options.includeTokensEstimate;
    }
    if (Object.keys(gap).length === 0) return undefined;
    return { gap };
  }

  private async postGraphql<TData>(
    payload: Record<string, unknown>,
    options?: ExecuteOptions,
    opts?: { allowErrorStatus?: boolean },
  ): Promise<GraphqlResponse<TData>> {
    const res = await this.fetchImpl(`${this.baseUrl}/graphql`, {
      method: "POST",
      headers: this.buildHeaders({
        "Content-Type": "application/json",
        Accept: "application/graphql-response+json, application/json",
        ...(options?.headers ?? {}),
      }),
      body: JSON.stringify(payload),
      signal: options?.signal,
    });
    const text = await res.text();
    let parsed: GraphqlResponse<TData>;
    try {
      parsed = JSON.parse(text) as GraphqlResponse<TData>;
    } catch {
      throw new GapSdkError(`Invalid GraphQL JSON response (HTTP ${res.status}): ${text}`, {
        status: res.status,
      });
    }
    if (!res.ok && !opts?.allowErrorStatus && !parsed.errors?.length) {
      throw new GapSdkError(`GraphQL request failed with HTTP ${res.status}`, {
        status: res.status,
        details: parsed,
      });
    }
    return parsed;
  }

  private async postMcp<TResult>(
    method: string,
    params: Record<string, unknown>,
    toolName?: string,
    signal?: AbortSignal,
  ): Promise<TResult> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": this.protocolVersion,
      "Mcp-Method": method,
    };
    if (toolName) headers["Mcp-Name"] = toolName;

    const res = await this.fetchImpl(`${this.baseUrl}/mcp`, {
      method: "POST",
      headers: this.buildHeaders(headers),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.nextRpcId(),
        method,
        params,
      }),
      signal,
    });
    const text = await res.text();
    let envelope: { result?: TResult; error?: { code?: number; message?: string; data?: unknown } };
    try {
      envelope = JSON.parse(text);
    } catch {
      throw new GapSdkError(`Invalid MCP JSON response (HTTP ${res.status}): ${text}`, {
        status: res.status,
      });
    }
    if (!res.ok || envelope.error) {
      throw new GapSdkError(
        envelope.error?.message ?? `MCP call ${method} failed with HTTP ${res.status}`,
        {
          status: res.status,
          code: envelope.error?.code !== undefined ? String(envelope.error.code) : undefined,
          details: envelope.error ?? envelope,
        },
      );
    }
    if (envelope.result === undefined) {
      throw new GapSdkError(`MCP response missing result for ${method}`, { status: res.status });
    }
    return envelope.result;
  }

  /**
   * Evaluates a bounded non-generative System-1 decision batch via `Query.gap.decide`
   * (`GQL-025`, `CMP-029`).
   */
  async decide(input: DecideInput, options?: ExecuteOptions): Promise<DecisionBatch> {
    const query = `query GapDecide($input: DecideInput!) {
  gap {
    decide(input: $input) {
      status
      model
      router
      inputTokens
      outputTokens
      warning
      answers {
        key
        kind
        choice
        score
        noul
        yes
        confidence
        probabilities { key probability }
      }
    }
  }
}`;
    const res = await this.execute<{ gap?: { decide?: DecisionBatch } }>(
      query,
      { input },
      options,
    );
    if (res.errors?.length) {
      const first = res.errors[0];
      throw new GapSdkError(first.message || "Query.gap.decide returned GraphQL errors", {
        code: typeof first.extensions?.code === "string" ? first.extensions.code : undefined,
        details: res.errors,
      });
    }
    const batch = res.data?.gap?.decide;
    if (!batch) {
      throw new GapSdkError("Query.gap.decide response missing data.gap.decide");
    }
    return batch;
  }

  /** Fetches the gateway's A2A v1.0 `AgentCard` (`/.well-known/agent-card.json`, `CMP-024`, `CMP-029`). */
  async agentCard(signal?: AbortSignal): Promise<A2aAgentCard> {
    const res = await this.fetchImpl(`${this.baseUrl}/.well-known/agent-card.json`, {
      headers: this.buildHeaders({ Accept: "application/json" }),
      signal,
    });
    const text = await res.text();
    let parsed: A2aAgentCard;
    try {
      parsed = JSON.parse(text) as A2aAgentCard;
    } catch {
      throw new GapSdkError(`Invalid AgentCard JSON (HTTP ${res.status}): ${text}`, {
        status: res.status,
      });
    }
    if (!res.ok) {
      throw new GapSdkError(`AgentCard returned HTTP ${res.status}`, {
        status: res.status,
        details: parsed,
      });
    }
    return parsed;
  }

  /** Sends an A2A v1.0 `SendMessage` request (`POST /a2a`, `CMP-021`, `CMP-029`). */
  async sendA2aMessage(
    params: A2aSendMessageParams,
    options?: A2aRequestOptions,
  ): Promise<A2aSendMessageResult> {
    const msgInput = params.message;
    let normalizedMessage: A2aMessage;
    if ("parts" in msgInput) {
      normalizedMessage = msgInput;
    } else if ("gapql" in msgInput) {
      normalizedMessage = {
        messageId: msgInput.messageId ?? `msg-${this.nextRpcId()}`,
        contextId: msgInput.contextId,
        taskId: msgInput.taskId,
        role: msgInput.role ?? "ROLE_USER",
        parts: [
          {
            data: {
              gapql: msgInput.gapql,
              ...(msgInput.variables ? { variables: msgInput.variables } : {}),
            },
            mediaType: "application/json",
          },
        ],
        ...(msgInput.metadata ? { metadata: msgInput.metadata } : {}),
      };
    } else {
      normalizedMessage = {
        messageId: msgInput.messageId ?? `msg-${this.nextRpcId()}`,
        contextId: msgInput.contextId,
        taskId: msgInput.taskId,
        role: msgInput.role ?? "ROLE_USER",
        parts: [{ text: msgInput.text }],
        ...(msgInput.metadata ? { metadata: msgInput.metadata } : {}),
      };
    }

    const rpcParams: Record<string, unknown> = {
      message: normalizedMessage,
    };
    if (params.returnImmediately !== undefined) {
      rpcParams.configuration = { returnImmediately: params.returnImmediately };
    }
    if (params.tenant !== undefined) rpcParams.tenant = params.tenant;
    if (params.metadata !== undefined) rpcParams.metadata = params.metadata;

    return this.postA2a<A2aSendMessageResult>("SendMessage", rpcParams, options);
  }

  /** Retrieves an A2A task by `id` via `GetTask` (`POST /a2a`, `CMP-029`). */
  async getA2aTask(
    taskId: string,
    opts?: { historyLength?: number } & A2aRequestOptions,
  ): Promise<A2aTask> {
    const params: Record<string, unknown> = { id: taskId };
    if (opts?.historyLength !== undefined) params.historyLength = opts.historyLength;
    return this.postA2a<A2aTask>("GetTask", params, opts);
  }

  /** Lists A2A tasks via `ListTasks` (`POST /a2a`, `CMP-029`). */
  async listA2aTasks(opts?: A2aListTasksOptions): Promise<A2aListTasksResult> {
    const params: Record<string, unknown> = {};
    if (opts?.contextId !== undefined) params.contextId = opts.contextId;
    if (opts?.pageSize !== undefined) params.pageSize = opts.pageSize;
    return this.postA2a<A2aListTasksResult>("ListTasks", params, opts);
  }

  /** Requests idempotent cancellation of an A2A task via `CancelTask` (`POST /a2a`, `CMP-029`). */
  async cancelA2aTask(taskId: string, options?: A2aRequestOptions): Promise<A2aTask> {
    return this.postA2a<A2aTask>("CancelTask", { id: taskId }, options);
  }

  private async postA2a<TResult>(
    method: string,
    params: Record<string, unknown>,
    options?: A2aRequestOptions,
  ): Promise<TResult> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "A2A-Version": options?.version ?? A2A_PROTOCOL_VERSION,
      ...(options?.headers ?? {}),
    };
    if (options?.extensions?.length) {
      headers["A2A-Extensions"] = options.extensions.join(", ");
    }
    const res = await this.fetchImpl(`${this.baseUrl}/a2a`, {
      method: "POST",
      headers: this.buildHeaders(headers),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.nextRpcId(),
        method,
        params,
      }),
      signal: options?.signal,
    });
    const text = await res.text();
    let envelope: { result?: TResult; error?: { code?: number; message?: string; data?: unknown } };
    try {
      envelope = JSON.parse(text);
    } catch {
      throw new GapSdkError(`Invalid A2A JSON response (HTTP ${res.status}): ${text}`, {
        status: res.status,
      });
    }
    if (!res.ok || envelope.error) {
      const errData = envelope.error?.data as Record<string, unknown> | undefined;
      const gapCode = typeof errData?.code === "string"
        ? errData.code
        : envelope.error?.code !== undefined
          ? String(envelope.error.code)
          : undefined;
      throw new GapSdkError(
        envelope.error?.message ?? `A2A call ${method} failed with HTTP ${res.status}`,
        {
          status: res.status,
          code: gapCode,
          details: envelope.error ?? envelope,
        },
      );
    }
    if (envelope.result === undefined) {
      throw new GapSdkError(`A2A response missing result for ${method}`, { status: res.status });
    }
    return envelope.result;
  }
}

function extractTaskState(record: Record<string, unknown>): string | undefined {
  if (typeof record.state === "string") return record.state;
  const data = record.data as Record<string, unknown> | undefined;
  if (data && typeof data.state === "string") return data.state;
  const task = data?.task as Record<string, unknown> | undefined;
  if (task && typeof task.state === "string") return task.state;
  return undefined;
}

function extractCandidateTypeNames(searchPayload: Record<string, unknown>): string[] {
  const names = new Set<string>();
  const data = (searchPayload.data ?? searchPayload) as Record<string, unknown>;
  const candidates = (data.hits ?? data.results ?? []) as Array<Record<string, unknown>>;
  if (!Array.isArray(candidates)) return [];
  for (const hit of candidates) {
    if (typeof hit.typeName === "string") names.add(hit.typeName);
    if (typeof hit.type === "string" && hit.type !== "Query" && hit.type !== "Mutation") {
      names.add(hit.type);
    }
  }
  return [...names];
}
