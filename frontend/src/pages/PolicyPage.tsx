import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Scale, ShieldCheck } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { Modal } from '../components/Modal';
import { StatusBadge } from '../components/StatusBadge';
import type { Agent, Delegation, PolicyEvaluation, PolicyRecord } from '../lib/api';
import { useAuth } from '../lib/authContext';

export function PolicyPage() {
  const { authenticated, activeKey, apiGet, apiPost } = useAuth();
  const [policies, setPolicies] = useState<PolicyRecord[]>([]);
  const [decisions, setDecisions] = useState<PolicyEvaluation[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [delegations, setDelegations] = useState<Delegation[]>([]);
  const [showCreate, setShowCreate] = useState(false);
  const [evalResult, setEvalResult] = useState<PolicyEvaluation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [polForm, setPolForm] = useState({
    policy_id: 'pol-default',
    subject_agents: '*',
    allowed_capabilities: 'read:docs, transfer:funds',
    denied_capabilities: '',
    require_human_approval: false,
    require_credential: false,
    enabled: true,
  });

  const [evalForm, setEvalForm] = useState({
    agent_id: '',
    delegation_id: '',
    capability: 'read:docs',
    resource: 'docs/readme.md',
    action: 'read',
    parameters_json: '{}',
    approval_id: '',
  });

  const load = useCallback(async () => {
    if (!authenticated) return;
    setError(null);
    try {
      const [p, dec, a, d] = await Promise.all([
        apiGet<PolicyRecord[]>('/policies'),
        apiGet<PolicyEvaluation[]>('/policy/decisions'),
        apiGet<Agent[]>('/agents'),
        apiGet<Delegation[]>('/delegations'),
      ]);
      setPolicies(p);
      setDecisions(dec.slice().reverse());
      setAgents(a);
      setDelegations(d);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load policies');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiPost('/policies', {
        policy_id: polForm.policy_id.trim(),
        subject_agents: polForm.subject_agents.split(',').map((s) => s.trim()).filter(Boolean),
        allowed_capabilities: polForm.allowed_capabilities.split(',').map((s) => s.trim()).filter(Boolean),
        denied_capabilities: polForm.denied_capabilities.split(',').map((s) => s.trim()).filter(Boolean),
        require_human_approval: polForm.require_human_approval,
        require_credential: polForm.require_credential,
        enabled: polForm.enabled,
      });
      setShowCreate(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Policy creation failed');
    } finally {
      setBusy(false);
    }
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setEvalResult(null);
    try {
      const parsedParams = evalForm.parameters_json.trim()
        ? JSON.parse(evalForm.parameters_json)
        : undefined;
      const res = await apiPost<PolicyEvaluation>('/policy/evaluate', {
        agent_id: evalForm.agent_id,
        delegation_id: evalForm.delegation_id,
        capability: evalForm.capability,
        resource: evalForm.resource,
        action: evalForm.action,
        parameters: parsedParams,
        approval_id: evalForm.approval_id.trim() || null,
      });
      setEvalResult(res);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Policy evaluation failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Deterministic Policy Engine"
      subtitle="Deny-by-default versioned policies, chain verification, and explicit ALLOW / DENY / REQUIRE_APPROVAL decisions."
    >
      {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

      <div className="dx-toolbar">
        <span className="dx-muted-pill">{policies.length} policy versions</span>
        {activeKey?.ownerType === 'controller' ? (
          <button type="button" className="dx-btn dx-btn-primary" onClick={() => setShowCreate(true)}>
            <Plus size={14} aria-hidden="true" /> New Policy Version
          </button>
        ) : null}
      </div>

      {!authenticated ? (
        <div className="dx-card"><p>Authenticate on Identity & Keys to evaluate policies.</p></div>
      ) : (
        <div className="dx-grid-2">
          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>Evaluate Authorization</h2>
                <p>No LLM is involved in authorization. Every decision is deterministic.</p>
              </div>
              <Scale size={18} aria-hidden="true" />
            </div>

            <form onSubmit={handleEvaluate} className="dx-form">
              <label>
                Acting Agent
                <select
                  required
                  value={evalForm.agent_id}
                  onChange={(e) => {
                    setEvalResult(null);
                    setEvalForm((f) => ({ ...f, agent_id: e.target.value }));
                  }}
                >
                  <option value="">Select agent</option>
                  {agents.map((a) => (
                    <option key={a.agent_id} value={a.agent_id}>{a.agent_id}</option>
                  ))}
                </select>
              </label>
              <label>
                Delegation
                <select
                  required
                  value={evalForm.delegation_id}
                  onChange={(e) => {
                    setEvalResult(null);
                    const d = delegations.find((x) => x.delegation_id === e.target.value);
                    setEvalForm((f) => ({
                      ...f,
                      delegation_id: e.target.value,
                      agent_id: d?.subject || f.agent_id,
                    }));
                  }}
                >
                  <option value="">Select delegation</option>
                  {delegations.map((d) => (
                    <option key={d.delegation_id} value={d.delegation_id}>
                      {d.issuer} → {d.subject} ({d.delegation_id.slice(0, 8)}…)
                    </option>
                  ))}
                </select>
              </label>
              <div className="dx-form-row">
                <label>
                  Capability
                  <input
                    required
                    value={evalForm.capability}
                    onChange={(e) => {
                      setEvalResult(null);
                      setEvalForm((f) => ({ ...f, capability: e.target.value }));
                    }}
                  />
                </label>
                <label>
                  Action
                  <input
                    required
                    value={evalForm.action}
                    onChange={(e) => {
                      setEvalResult(null);
                      setEvalForm((f) => ({ ...f, action: e.target.value }));
                    }}
                  />
                </label>
              </div>
              <label>
                Resource
                <input
                  required
                  value={evalForm.resource}
                  onChange={(e) => {
                    setEvalResult(null);
                    setEvalForm((f) => ({ ...f, resource: e.target.value }));
                  }}
                />
              </label>
              <label>
                Parameters (JSON)
                <input
                  className="dx-mono"
                  value={evalForm.parameters_json}
                  onChange={(e) => {
                    setEvalResult(null);
                    setEvalForm((f) => ({ ...f, parameters_json: e.target.value }));
                  }}
                />
              </label>
              <label>
                Approval ID (optional)
                <input
                  className="dx-mono"
                  value={evalForm.approval_id}
                  onChange={(e) => {
                    setEvalResult(null);
                    setEvalForm((f) => ({ ...f, approval_id: e.target.value }));
                  }}
                  placeholder="Supply approved ID for HIGH/CRITICAL actions"
                />
              </label>
              <button type="submit" className="dx-btn dx-btn-primary" disabled={busy}>
                <ShieldCheck size={15} aria-hidden="true" /> Evaluate Policy
              </button>
            </form>

            {evalResult ? (
              <div className="dx-eval-box" role="region" aria-label="Evaluation outcome">
                <div className="dx-card-head">
                  <StatusBadge status={evalResult.decision} />
                  <span className="dx-mono">{evalResult.reason_code}</span>
                </div>
                <dl className="dx-kv-list">
                  <div><dt>Risk Level</dt><dd>{evalResult.risk_level}</dd></div>
                  <div><dt>Policy</dt><dd>{evalResult.policy_id ? `${evalResult.policy_id} v${evalResult.policy_version}` : 'None'}</dd></div>
                  {evalResult.approval_id ? (
                    <div><dt>Approval ID</dt><dd className="dx-mono">{evalResult.approval_id}</dd></div>
                  ) : null}
                </dl>
                <pre className="dx-pre">{JSON.stringify(evalResult.evidence, null, 2)}</pre>
              </div>
            ) : null}
          </section>

          <section className="dx-card">
            <h2>Policies & Recent Decisions</h2>
            <div className="dx-list">
              {policies.map((p) => (
                <div key={p.policy_row_id} className="dx-list-row">
                  <div>
                    <strong>{p.policy_id} v{p.version}</strong>
                    <small>Allow: {p.allowed_capabilities.join(', ') || 'none'}</small>
                    <small>
                      {p.require_human_approval ? 'HITL required · ' : ''}
                      {p.require_credential ? 'VC required · ' : ''}
                      Agents: {p.subject_agents.join(', ')}
                    </small>
                  </div>
                  <StatusBadge status={p.enabled ? 'ACTIVE' : 'CANCELLED'} label={p.enabled ? 'ENABLED' : 'DISABLED'} />
                </div>
              ))}
            </div>

            <h3 className="dx-divider-top">Decision History ({decisions.length})</h3>
            <div className="dx-list">
              {decisions.slice(0, 8).map((d) => (
                <div key={d.evaluation_id} className="dx-list-row">
                  <div>
                    <strong>{d.agent_id} · {d.capability}</strong>
                    <small className="dx-mono">{d.reason_code} · {d.risk_level}</small>
                  </div>
                  <StatusBadge status={d.decision} />
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {showCreate ? (
        <Modal
          title="Create Policy Version"
          subtitle="Policies are immutable per version; creating a new version supersedes prior versions."
          onClose={() => setShowCreate(false)}
        >
          <form onSubmit={handleCreatePolicy} className="dx-form">
            <label>
              Policy ID
              <input
                required
                value={polForm.policy_id}
                onChange={(e) => setPolForm((f) => ({ ...f, policy_id: e.target.value }))}
              />
            </label>
            <label>
              Subject Agents (comma-separated or *)
              <input
                required
                value={polForm.subject_agents}
                onChange={(e) => setPolForm((f) => ({ ...f, subject_agents: e.target.value }))}
              />
            </label>
            <label>
              Allowed Capabilities
              <input
                value={polForm.allowed_capabilities}
                onChange={(e) => setPolForm((f) => ({ ...f, allowed_capabilities: e.target.value }))}
              />
            </label>
            <label>
              Denied Capabilities
              <input
                value={polForm.denied_capabilities}
                onChange={(e) => setPolForm((f) => ({ ...f, denied_capabilities: e.target.value }))}
              />
            </label>
            <label className="dx-checkbox">
              <input
                type="checkbox"
                checked={polForm.require_human_approval}
                onChange={(e) => setPolForm((f) => ({ ...f, require_human_approval: e.target.checked }))}
              />
              <span>Require human approval for all matching actions</span>
            </label>
            <label className="dx-checkbox">
              <input
                type="checkbox"
                checked={polForm.require_credential}
                onChange={(e) => setPolForm((f) => ({ ...f, require_credential: e.target.checked }))}
              />
              <span>Require valid W3C VC / UCAN-aligned credential</span>
            </label>
            <label className="dx-checkbox">
              <input
                type="checkbox"
                checked={polForm.enabled}
                onChange={(e) => setPolForm((f) => ({ ...f, enabled: e.target.checked }))}
              />
              <span>Policy enabled</span>
            </label>
            <button type="submit" className="dx-btn dx-btn-primary" disabled={busy}>
              Publish Policy Version
            </button>
          </form>
        </Modal>
      ) : null}
    </AppShell>
  );
}
