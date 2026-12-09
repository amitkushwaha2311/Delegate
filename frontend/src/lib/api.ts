import { buildSignedHeaders, type OwnerType, type StoredKeyEntry } from './crypto';

export const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000';

export class ApiError extends Error {
  status: number;
  detail: string;
  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

export type Agent = {
  agent_id: string;
  controller: string;
  display_name: string;
};

export type PublicKeyRecord = {
  key_id: string;
  owner_type: OwnerType;
  owner_id: string;
  algorithm: string;
  public_key_b64: string;
  status: 'active' | 'rotated' | 'revoked';
  created_at: number;
  rotated_at?: number | null;
  expires_at?: number | null;
};

export type Delegation = {
  delegation_id: string;
  issuer: string;
  subject: string;
  capabilities: string[];
  issued_at: number;
  expires_at: number;
  parent_id?: string | null;
  key_id: string;
  signature: string;
  revoked?: boolean;
};

export type PolicyRecord = {
  policy_row_id: string;
  policy_id: string;
  version: number;
  controller: string;
  subject_agents: string[];
  allowed_capabilities: string[];
  denied_capabilities: string[];
  resource_constraints: Record<string, unknown>;
  action_constraints: Record<string, unknown>;
  risk_level?: string | null;
  require_human_approval: boolean;
  allow_agent_self_approval: boolean;
  require_credential: boolean;
  valid_from?: string | null;
  valid_until?: string | null;
  enabled: boolean;
  created_at: string;
};

export type PolicyEvaluation = {
  evaluation_id: string;
  agent_id: string;
  delegation_id: string;
  capability: string;
  resource: string;
  action: string;
  params_hash: string;
  policy_id?: string | null;
  policy_version?: number | null;
  risk_level: string;
  decision: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
  reason_code: string;
  approval_id?: string | null;
  evidence: Record<string, unknown>;
  evaluated_at: string;
};

export type ApprovalRequest = {
  approval_id: string;
  controller: string;
  agent_id: string;
  delegation_id: string;
  policy_id: string;
  policy_version: number;
  capability: string;
  resource: string;
  action: string;
  params_hash: string;
  risk_level: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'CANCELLED';
  used: boolean;
  used_at?: string | null;
  expires_at: string;
  created_at: string;
};

export type ApprovalDecision = {
  decision_id: string;
  approval_id: string;
  decider_type: string;
  decider_id: string;
  decision: string;
  reason?: string | null;
  decided_at: string;
};

export type ToolDefinition = {
  tool_row_id: string;
  tool_id: string;
  version: number;
  controller: string;
  description: string;
  input_schema: Record<string, unknown>;
  required_capability: string;
  risk_level: string;
  resource_constraints: Record<string, unknown>;
  timeout_seconds: number;
  require_human_approval: boolean;
  isolation_level: string;
  idempotent: boolean;
  handler_kind: string;
  enabled: boolean;
  created_at: string;
};

export type ExecutionRecord = {
  execution_id: string;
  controller: string;
  agent_id: string;
  delegation_id: string;
  tool_id: string;
  tool_version: number;
  action: string;
  resource: string;
  parameters: Record<string, unknown>;
  params_hash: string;
  policy_evaluation_id?: string | null;
  policy_id?: string | null;
  policy_version?: number | null;
  approval_id?: string | null;
  status:
    | 'PROPOSED'
    | 'DENIED'
    | 'WAITING_APPROVAL'
    | 'AUTHORIZED'
    | 'RUNNING'
    | 'SUCCEEDED'
    | 'FAILED'
    | 'CANCELLED'
    | 'EXPIRED';
  idempotency_key?: string | null;
  output_hash?: string | null;
  sanitized_output?: Record<string, unknown> | null;
  failure_reason?: string | null;
  expires_at: string;
  started_at?: string | null;
  ended_at?: string | null;
  created_at: string;
};

export type ExecutionEvidence = {
  evidence_id: string;
  execution_id: string;
  agent_id: string;
  delegation_id: string;
  policy_id?: string | null;
  policy_version?: number | null;
  tool_id: string;
  tool_version: number;
  params_hash: string;
  approval_id?: string | null;
  status: string;
  output_hash?: string | null;
  sanitized_output?: Record<string, unknown> | null;
  failure_reason?: string | null;
  started_at?: string | null;
  ended_at?: string | null;
  recorded_at: string;
};

export type BlockchainEvent = {
  event_id: string;
  chain_id: number;
  contract_address: string;
  block_number: number;
  block_hash: string;
  tx_hash: string;
  log_index: number;
  event_name: string;
  delegation_id_hash: string;
  payload: Record<string, unknown>;
  confirmed: boolean;
  indexed_at: number;
};

export type BlockchainTransaction = {
  tx_record_id: string;
  delegation_id: string;
  operation: string;
  idempotency_key: string;
  tx_hash?: string | null;
  chain_id: number;
  contract_address: string;
  status: string;
  block_number?: number | null;
  block_hash?: string | null;
  confirmations: number;
  error_message?: string | null;
  created_at: number;
  updated_at: number;
};

export type AuditEvent = {
  at?: number;
  timestamp?: string;
  event: string;
  [key: string]: unknown;
};

export async function publicRequest<T>(
  path: string,
  method: 'GET' | 'POST' = 'GET',
  body?: unknown,
): Promise<T> {
  const bodyText = body !== undefined ? JSON.stringify(body) : undefined;
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: bodyText,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(res.status, data?.detail || `Request failed (${res.status})`);
  }
  return data as T;
}

export async function signedRequest<T>(
  key: StoredKeyEntry,
  path: string,
  method: 'GET' | 'POST' = 'GET',
  body?: unknown,
  onUnauthorized?: (detail: string) => void,
): Promise<T> {
  const bodyText = body !== undefined ? JSON.stringify(body) : null;
  const headers = await buildSignedHeaders(key, method, path, bodyText);
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: bodyText ?? undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = data?.detail || `Request failed (${res.status})`;
    if (res.status === 401 && onUnauthorized) {
      onUnauthorized(detail);
    }
    throw new ApiError(res.status, detail);
  }
  return data as T;
}
