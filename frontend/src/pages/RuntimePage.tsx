import React, { useCallback, useEffect, useState } from 'react';
import { Cpu, Play, Plus, ShieldAlert, Square } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { Modal } from '../components/Modal';
import { StatusBadge } from '../components/StatusBadge';
import type { Agent, Delegation, ExecutionEvidence, ExecutionRecord, ToolDefinition } from '../lib/api';
import { useAuth } from '../lib/authContext';

export function RuntimePage() {
  const { authenticated, activeKey, apiGet, apiPost } = useAuth();
  const [tools, setTools] = useState<ToolDefinition[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [delegations, setDelegations] = useState<Delegation[]>([]);
  const [execution, setExecution] = useState<ExecutionRecord | null>(null);
  const [evidence, setEvidence] = useState<ExecutionEvidence[]>([]);
  const [lookupId, setLookupId] = useState('');
  const [showRegister, setShowRegister] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [toolForm, setToolForm] = useState({
    tool_id: 'doc-reader',
    description: 'Read scoped document resource',
    required_capability: 'read:docs',
    handler_kind: 'doc_reader',
    timeout_seconds: '5',
    isolation_level: 'subprocess',
    require_human_approval: false,
  });

  const [proposeForm, setProposeForm] = useState({
    agent_id: '',
    delegation_id: '',
    tool_id: '',
    tool_version: '1',
    action: 'read',
    resource: 'docs/readme.md',
    parameters_json: '{}',
    approval_id: '',
    execute_now: true,
  });

  const load = useCallback(async () => {
    if (!authenticated) return;
    setError(null);
    try {
      const [t, a, d] = await Promise.all([
        apiGet<ToolDefinition[]>('/tools'),
        apiGet<Agent[]>('/agents'),
        apiGet<Delegation[]>('/delegations'),
      ]);
      setTools(t);
      setAgents(a);
      setDelegations(d);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load runtime registry');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  const loadExecution = async (executionId: string) => {
    const [rec, ev] = await Promise.all([
      apiGet<ExecutionRecord>(`/runtime/executions/${executionId}`),
      apiGet<ExecutionEvidence[]>(`/runtime/executions/${executionId}/evidence`),
    ]);
    setExecution(rec);
    setEvidence(ev);
  };

  const handleRegisterTool = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiPost('/tools', {
        tool_id: toolForm.tool_id.trim(),
        description: toolForm.description.trim(),
        input_schema: {},
        required_capability: toolForm.required_capability.trim(),
        timeout_seconds: Number(toolForm.timeout_seconds),
        isolation_level: toolForm.isolation_level,
        require_human_approval: toolForm.require_human_approval,
        handler_kind: toolForm.handler_kind,
      });
      setShowRegister(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Tool registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const params = proposeForm.parameters_json.trim()
        ? JSON.parse(proposeForm.parameters_json)
        : {};
      const rec = await apiPost<ExecutionRecord>('/runtime/propose', {
        agent_id: proposeForm.agent_id,
        delegation_id: proposeForm.delegation_id,
        tool_id: proposeForm.tool_id,
        tool_version: Number(proposeForm.tool_version),
        action: proposeForm.action,
        resource: proposeForm.resource,
        parameters: params,
        approval_id: proposeForm.approval_id.trim() || null,
        execute_now: proposeForm.execute_now,
      });
      await loadExecution(rec.execution_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Proposal failed');
    } finally {
      setBusy(false);
    }
  };

  const handleExecute = async () => {
    if (!execution) return;
    setBusy(true);
    setError(null);
    try {
      const rec = await apiPost<ExecutionRecord>(
        `/runtime/executions/${execution.execution_id}/execute`,
        {},
      );
      await loadExecution(rec.execution_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Execution failed');
    } finally {
      setBusy(false);
    }
  };

  const handleCancel = async () => {
    if (!execution) return;
    setBusy(true);
    setError(null);
    try {
      const rec = await apiPost<ExecutionRecord>(
        `/runtime/executions/${execution.execution_id}/cancel`,
        { reason: 'cancelled from console' },
      );
      await loadExecution(rec.execution_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cancellation failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Agent Runtime & Tool Sandbox"
      subtitle="AI proposes actions; PolicyEngine decides. Registered handlers run inside isolated python -I subprocesses."
    >
      <div className="dx-alert dx-alert-warn" role="note">
        <ShieldAlert size={16} aria-hidden="true" />
        <span>
          <strong>Security boundary notice:</strong> Subprocess isolation (<code>python -I</code>, stripped env, blocked Python sockets) is not equivalent to OS/container seccomp isolation, and key-name output redaction is not complete secret detection. Tools requiring container isolation fail closed.
        </span>
      </div>

      {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

      <div className="dx-toolbar">
        <div className="dx-row-actions">
          <input
            aria-label="Lookup execution ID"
            className="dx-inline-input dx-mono"
            placeholder="Lookup execution ID…"
            value={lookupId}
            onChange={(e) => setLookupId(e.target.value)}
          />
          <button
            type="button"
            className="dx-btn dx-btn-secondary"
            disabled={!authenticated || !lookupId.trim()}
            onClick={() => loadExecution(lookupId.trim()).catch((e) => setError(e.message))}
          >
            Inspect Execution
          </button>
        </div>
        {activeKey?.ownerType === 'controller' ? (
          <button type="button" className="dx-btn dx-btn-primary" onClick={() => setShowRegister(true)}>
            <Plus size={14} aria-hidden="true" /> Register Tool
          </button>
        ) : null}
      </div>

      {!authenticated ? (
        <div className="dx-card"><p>Authenticate on Identity & Keys to propose or execute tool actions.</p></div>
      ) : (
        <div className="dx-grid-2">
          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>Propose Agent Action</h2>
                <p>Executes only after PolicyEngine returns ALLOW and single-use approvals are consumed.</p>
              </div>
              <Cpu size={18} aria-hidden="true" />
            </div>
            <form onSubmit={handlePropose} className="dx-form">
              <label>
                Agent
                <select required value={proposeForm.agent_id} onChange={(e) => setProposeForm((f) => ({ ...f, agent_id: e.target.value }))}>
                  <option value="">Select agent</option>
                  {agents.map((a) => <option key={a.agent_id} value={a.agent_id}>{a.agent_id}</option>)}
                </select>
              </label>
              <label>
                Delegation
                <select
                  required
                  value={proposeForm.delegation_id}
                  onChange={(e) => {
                    const d = delegations.find((x) => x.delegation_id === e.target.value);
                    setProposeForm((f) => ({ ...f, delegation_id: e.target.value, agent_id: d?.subject || f.agent_id }));
                  }}
                >
                  <option value="">Select delegation</option>
                  {delegations.map((d) => (
                    <option key={d.delegation_id} value={d.delegation_id}>{d.issuer} → {d.subject}</option>
                  ))}
                </select>
              </label>
              <div className="dx-form-row">
                <label>
                  Tool
                  <select
                    required
                    value={proposeForm.tool_id}
                    onChange={(e) => {
                      const t = tools.find((x) => x.tool_id === e.target.value);
                      setProposeForm((f) => ({
                        ...f,
                        tool_id: e.target.value,
                        tool_version: t ? String(t.version) : f.tool_version,
                      }));
                    }}
                  >
                    <option value="">Select tool</option>
                    {tools.map((t) => (
                      <option key={t.tool_row_id} value={t.tool_id}>{t.tool_id} v{t.version} ({t.required_capability})</option>
                    ))}
                  </select>
                </label>
                <label>
                  Version
                  <input
                    type="number"
                    min={1}
                    value={proposeForm.tool_version}
                    onChange={(e) => setProposeForm((f) => ({ ...f, tool_version: e.target.value }))}
                  />
                </label>
              </div>
              <div className="dx-form-row">
                <label>
                  Action
                  <input required value={proposeForm.action} onChange={(e) => setProposeForm((f) => ({ ...f, action: e.target.value }))} />
                </label>
                <label>
                  Resource
                  <input required value={proposeForm.resource} onChange={(e) => setProposeForm((f) => ({ ...f, resource: e.target.value }))} />
                </label>
              </div>
              <label>
                Parameters (JSON)
                <input
                  className="dx-mono"
                  value={proposeForm.parameters_json}
                  onChange={(e) => setProposeForm((f) => ({ ...f, parameters_json: e.target.value }))}
                />
              </label>
              <label className="dx-checkbox">
                <input
                  type="checkbox"
                  checked={proposeForm.execute_now}
                  onChange={(e) => setProposeForm((f) => ({ ...f, execute_now: e.target.checked }))}
                />
                <span>Execute immediately if PolicyEngine returns ALLOW</span>
              </label>
              <button type="submit" className="dx-btn dx-btn-primary" disabled={busy}>
                <Play size={14} aria-hidden="true" /> Submit Proposal
              </button>
            </form>
          </section>

          <section className="dx-card">
            <h2>Tool Registry ({tools.length})</h2>
            {tools.length === 0 ? (
              <p className="dx-empty-inline">No tools registered yet.</p>
            ) : (
              <div className="dx-list">
                {tools.map((t) => (
                  <div key={t.tool_row_id} className="dx-list-row">
                    <div>
                      <strong>{t.tool_id} v{t.version}</strong>
                      <small>{t.required_capability} · {t.handler_kind} · {t.isolation_level} · {t.timeout_seconds}s</small>
                    </div>
                    <StatusBadge status={t.risk_level} />
                  </div>
                ))}
              </div>
            )}

            {execution ? (
              <div className="dx-eval-box dx-divider-top">
                <div className="dx-card-head">
                  <StatusBadge status={execution.status} />
                  <span className="dx-mono">{execution.execution_id.slice(0, 12)}…</span>
                </div>
                <dl className="dx-kv-list">
                  <div><dt>Tool</dt><dd>{execution.tool_id} v{execution.tool_version}</dd></div>
                  <div><dt>Policy</dt><dd>{execution.policy_id ? `${execution.policy_id} v${execution.policy_version}` : '—'}</dd></div>
                  <div><dt>Params Hash</dt><dd className="dx-mono">{execution.params_hash.slice(0, 20)}…</dd></div>
                  {execution.approval_id ? <div><dt>Approval ID</dt><dd className="dx-mono">{execution.approval_id}</dd></div> : null}
                  {execution.failure_reason ? <div><dt>Failure</dt><dd>{execution.failure_reason}</dd></div> : null}
                  {execution.output_hash ? <div><dt>Output Hash</dt><dd className="dx-mono">{execution.output_hash.slice(0, 20)}…</dd></div> : null}
                </dl>
                <div className="dx-row-actions">
                  {(execution.status === 'AUTHORIZED' || execution.status === 'WAITING_APPROVAL') ? (
                    <button type="button" className="dx-btn dx-btn-primary" disabled={busy} onClick={handleExecute}>
                      <Play size={14} aria-hidden="true" /> Execute Authorized
                    </button>
                  ) : null}
                  {(execution.status === 'PROPOSED' || execution.status === 'WAITING_APPROVAL' || execution.status === 'AUTHORIZED') ? (
                    <button type="button" className="dx-btn dx-btn-danger" disabled={busy} onClick={handleCancel}>
                      <Square size={14} aria-hidden="true" /> Cancel
                    </button>
                  ) : null}
                </div>
                {execution.sanitized_output ? (
                  <pre className="dx-pre">{JSON.stringify(execution.sanitized_output, null, 2)}</pre>
                ) : null}
                {evidence.length > 0 ? (
                  <p className="dx-hint">Recorded {evidence.length} immutable execution evidence snapshot(s).</p>
                ) : null}
              </div>
            ) : null}
          </section>
        </div>
      )}

      {showRegister ? (
        <Modal
          title="Register Sandbox Tool"
          subtitle="Only allowlisted deterministic handlers may be registered."
          onClose={() => setShowRegister(false)}
        >
          <form onSubmit={handleRegisterTool} className="dx-form">
            <label>
              Tool ID
              <input required value={toolForm.tool_id} onChange={(e) => setToolForm((f) => ({ ...f, tool_id: e.target.value }))} />
            </label>
            <label>
              Description
              <input required value={toolForm.description} onChange={(e) => setToolForm((f) => ({ ...f, description: e.target.value }))} />
            </label>
            <label>
              Required Capability
              <input required value={toolForm.required_capability} onChange={(e) => setToolForm((f) => ({ ...f, required_capability: e.target.value }))} />
            </label>
            <div className="dx-form-row">
              <label>
                Allowlisted Handler
                <select value={toolForm.handler_kind} onChange={(e) => setToolForm((f) => ({ ...f, handler_kind: e.target.value }))}>
                  <option value="doc_reader">doc_reader</option>
                  <option value="echo_sanitized">echo_sanitized</option>
                  <option value="ledger_transfer_sim">ledger_transfer_sim</option>
                </select>
              </label>
              <label>
                Isolation Level
                <select value={toolForm.isolation_level} onChange={(e) => setToolForm((f) => ({ ...f, isolation_level: e.target.value }))}>
                  <option value="subprocess">subprocess (python -I)</option>
                  <option value="container">container (fails closed locally)</option>
                </select>
              </label>
            </div>
            <button type="submit" className="dx-btn dx-btn-primary" disabled={busy}>
              Register Tool Version
            </button>
          </form>
        </Modal>
      ) : null}
    </AppShell>
  );
}
