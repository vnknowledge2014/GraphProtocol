export const GAP_MCP_PROTOCOL_VERSION = "2026-07-28" as const;

export type SearchKind = "operation" | "type" | "field" | "node_category";
export type TaskAction = "get" | "list" | "cancel" | "decide" | "submit";
export type TaskDecision = "approve" | "deny";
export type TaskState =
  | "submitted"
  | "working"
  | "input_required"
  | "completed"
  | "failed"
  | "canceled"
  | "rejected"
  | string;

export interface GapBudget {
  tokens?: number;
  ms?: number;
}

export interface GapRequestExtensions {
  deadlineMs?: number;
  budget?: GapBudget;
  includeTokensEstimate?: boolean;
  persistedQuery?: {
    version: 1;
    sha256Hash: string;
  };
}

export interface GraphqlErrorLocation {
  line: number;
  column: number;
}

export interface GraphqlErrorEntry {
  message: string;
  locations?: GraphqlErrorLocation[];
  path?: Array<string | number>;
  extensions?: Record<string, unknown>;
}

export interface GraphqlResponse<TData = Record<string, unknown>> {
  data?: TData | null;
  errors?: GraphqlErrorEntry[];
  extensions?: Record<string, unknown>;
}

export interface ExecuteOptions {
  operationName?: string;
  budget?: GapBudget;
  deadlineMs?: number;
  includeTokensEstimate?: boolean;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface PersistedOperationEntry {
  name?: string;
  sha256Hash: string;
  document: string;
}

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  annotations?: McpToolAnnotations;
  inputSchema: Record<string, unknown>;
}

export interface McpToolCallResult<TStructured = Record<string, unknown>> {
  content?: Array<{ type: string; text?: string; [key: string]: unknown }>;
  structuredContent?: TStructured;
  isError?: boolean;
  _meta?: Record<string, unknown>;
}

export interface GapSearchOptions {
  kinds?: SearchKind[];
  limit?: number;
  budgetTokens?: number;
  signal?: AbortSignal;
}

export interface GapDescribeTypesOptions {
  depth?: number;
  signal?: AbortSignal;
}

export interface GapTaskArgs {
  action: TaskAction;
  id?: string;
  decision?: TaskDecision;
  note?: string;
  input?: Record<string, unknown>;
}

export interface TaskRecord {
  id: string;
  state: TaskState;
  result?: unknown;
  error?: unknown;
  [key: string]: unknown;
}

export interface SseEventFrame<TData = Record<string, unknown>> {
  event: string;
  data?: GraphqlResponse<TData> | null;
  rawData?: string;
}

export interface GapClientOptions {
  baseUrl: string;
  token?: string;
  protocolVersion?: string;
  defaultHeaders?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export const A2A_PROTOCOL_VERSION = "1.0" as const;

export type DecisionQuestionKind = "CHOICE" | "SCORE" | "NOUL";
export type DecisionStatus = "COMPLETED" | "DEGRADED" | "UNAVAILABLE" | string;

export interface DecisionCriterionInput {
  key: string;
  description: string;
}

export interface DecisionQuestionInput {
  key: string;
  kind: DecisionQuestionKind;
  instructions: string;
  criteria?: DecisionCriterionInput[];
}

export interface DecideInput {
  state: unknown;
  questions: DecisionQuestionInput[];
}

export interface DecisionProbability {
  key: string;
  probability: number;
}

export interface DecisionAnswer {
  key: string;
  kind: DecisionQuestionKind | string;
  choice?: string | null;
  score?: number | null;
  noul?: number | null;
  yes?: boolean | null;
  confidence: number;
  probabilities: DecisionProbability[];
}

export interface DecisionBatch {
  status: DecisionStatus;
  model: string;
  router: string;
  inputTokens: number;
  outputTokens: number;
  warning?: string | null;
  answers: DecisionAnswer[];
}

export interface A2aPart {
  text?: string;
  data?: Record<string, unknown>;
  mediaType?: string;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface A2aMessage {
  messageId: string;
  contextId?: string;
  taskId?: string;
  role: string;
  parts: A2aPart[];
  metadata?: Record<string, unknown>;
  extensions?: string[];
  referenceTaskIds?: string[];
}

export interface A2aTaskStatus {
  state: string;
  message?: A2aMessage | null;
  timestamp?: string | null;
}

export interface A2aArtifact {
  artifactId: string;
  name?: string | null;
  description?: string | null;
  parts: A2aPart[];
  metadata?: Record<string, unknown>;
  extensions?: string[];
}

export interface A2aTask {
  id: string;
  contextId: string;
  status: A2aTaskStatus;
  artifacts: A2aArtifact[];
  history: A2aMessage[];
  metadata: Record<string, unknown>;
}

export interface A2aAgentCard {
  name: string;
  description?: string;
  version?: string;
  supportedInterfaces?: Array<Record<string, unknown>>;
  capabilities?: Record<string, unknown>;
  skills?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface A2aRequestOptions {
  headers?: Record<string, string>;
  extensions?: string[];
  version?: string;
  signal?: AbortSignal;
}

export type A2aTextMessageShortcut = {
  text: string;
  messageId?: string;
  contextId?: string;
  taskId?: string;
  role?: string;
  metadata?: Record<string, unknown>;
};

export type A2aGapqlMessageShortcut = {
  gapql: string;
  variables?: Record<string, unknown>;
  messageId?: string;
  contextId?: string;
  taskId?: string;
  role?: string;
  metadata?: Record<string, unknown>;
};

export interface A2aSendMessageParams {
  message: A2aMessage | A2aTextMessageShortcut | A2aGapqlMessageShortcut;
  returnImmediately?: boolean;
  tenant?: string;
  metadata?: Record<string, unknown>;
}

export interface A2aSendMessageResult {
  task?: A2aTask;
  message?: A2aMessage;
  [key: string]: unknown;
}

export interface A2aListTasksOptions extends A2aRequestOptions {
  contextId?: string;
  pageSize?: number;
}

export interface A2aListTasksResult {
  tasks: A2aTask[];
  nextPageToken?: string;
  totalSize?: number;
}

export class GapSdkError extends Error {
  readonly status?: number;
  readonly code?: string;
  readonly details?: unknown;

  constructor(message: string, opts?: { status?: number; code?: string; details?: unknown }) {
    super(message);
    this.name = "GapSdkError";
    this.status = opts?.status;
    this.code = opts?.code;
    this.details = opts?.details;
  }
}
