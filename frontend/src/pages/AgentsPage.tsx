import React, { useCallback, useEffect, useState } from 'react';
import { Bot, KeyRound, Plus, RefreshCw } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { Modal } from '../components/Modal';
import { StatusBadge } from '../components/StatusBadge';
import { type Agent, type Delegation, type PublicKeyRecord } from '../lib/api';
import { useAuth } from '../lib/authContext';

export function AgentsPage() {
  const { authenticated, activeKey, apiGet, apiPost } = useAuth();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [delegations, setDelegations] = useState<Delegation[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<Agent | null>(null);
  const [agentKeys, setAgentKeys] = useState<PublicKeyRecord[]>([]);
  const [showRegister, setShowRegister] = useState(false);
  const [form, setForm] = useState({ agent_id: '', display_name: '', controller: activeKey?.ownerId || 'demo-org' });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!authenticated) return;
    setError(null);
    try {
      const [a, d] = await Promise.all([apiGet<Agent[]>('/agents'), apiGet<Delegation[]>('/delegations')]);
      setAgents(a);
      setDelegations(d);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load agents');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  const inspectKeys = async (agent: Agent) => {
    setSelectedAgent(agent);
    setError(null);
    try {
      const keys = await apiGet<PublicKeyRecord[]>(`/agents/${agent.agent_id}/keys`);
      setAgentKeys(keys);
    } catch (err) {
      setAgentKeys([]);
      setError(err instanceof Error ? err.message : 'Failed to fetch agent keys');
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiPost('/agents', form);
      setShowRegister(false);
      setForm({ agent_id: '', display_name: '', controller: activeKey?.ownerId || 'demo-org' });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setBusy(false);
    }
  };

  const rotateServerKey = async (agentId: string) => {
    setBusy(true);
    setError(null);
    try {
      await apiPost(`/agents/${agentId}/keys/rotate`, {});
      const keys = await apiGet<PublicKeyRecord[]>(`/agents/${agentId}/keys`);
      setAgentKeys(keys);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Key rotation failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Agent Identities"
      subtitle="Registered agents, controller bindings, and Ed25519 public key lifecycles."
    >
      {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

      <div className="dx-toolbar">
        <span className="dx-muted-pill">{agents.length} registered agents</span>
        <div className="dx-row-actions">
          <button type="button" className="dx-btn dx-btn-secondary" onClick={load} disabled={!authenticated}>
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
          <button type="button" className="dx-btn dx-btn-primary" onClick={() => setShowRegister(true)}>
            <Plus size={14} aria-hidden="true" /> Register Agent
          </button>
        </div>
      </div>

      {!authenticated ? (
        <div className="dx-card"><p>Authenticate on Identity & Keys to inspect registered agents and keys.</p></div>
      ) : (
        <div className="dx-grid-2">
          <section className="dx-card">
            <h2>Registered Agents</h2>
            {agents.length === 0 ? (
              <p className="dx-empty-inline">No agents registered yet.</p>
            ) : (
              <div className="dx-list">
                {agents.map((a) => {
                  const inbound = delegations.filter((d) => d.subject === a.agent_id).length;
                  const outbound = delegations.filter((d) => d.issuer === a.agent_id).length;
                  return (
                    <div key={a.agent_id} className="dx-list-row">
                      <div>
                        <strong><Bot size={14} aria-hidden="true" /> {a.display_name || a.agent_id}</strong>
                        <small className="dx-mono">ID: {a.agent_id} · Controller: {a.controller}</small>
                        <small>Delegations: {inbound} received · {outbound} issued</small>
                      </div>
                      <button
                        type="button"
                        className="dx-btn dx-btn-secondary"
                        onClick={() => inspectKeys(a)}
                      >
                        <KeyRound size={14} aria-hidden="true" /> Keys
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="dx-card">
            <h2>{selectedAgent ? `Keys for ${selectedAgent.agent_id}` : 'Select an Agent'}</h2>
            {!selectedAgent ? (
              <p className="dx-empty-inline">Choose an agent to inspect its Ed25519 public keys and rotate keys.</p>
            ) : (
              <>
                <div className="dx-row-actions" style={{ marginBottom: 12 }}>
                  <button
                    type="button"
                    className="dx-btn dx-btn-secondary"
                    disabled={busy}
                    onClick={() => rotateServerKey(selectedAgent.agent_id)}
                  >
                    <RefreshCw size={14} aria-hidden="true" /> Rotate Agent Key
                  </button>
                </div>
                <div className="dx-list">
                  {agentKeys.map((k) => (
                    <div key={k.key_id} className="dx-list-row">
                      <div>
                        <strong className="dx-mono">{k.key_id}</strong>
                        <small className="dx-mono">{k.algorithm} · {k.public_key_b64.slice(0, 20)}…</small>
                      </div>
                      <StatusBadge status={k.status} />
                    </div>
                  ))}
                </div>
              </>
            )}
          </section>
        </div>
      )}

      {showRegister ? (
        <Modal
          title="Register Agent Identity"
          subtitle="Creates an agent bound to a controller identity."
          onClose={() => setShowRegister(false)}
        >
          <form onSubmit={handleRegister} className="dx-form">
            <label>
              Agent ID
              <input
                required
                minLength={2}
                value={form.agent_id}
                onChange={(e) => setForm((f) => ({ ...f, agent_id: e.target.value }))}
                placeholder="research-agent"
              />
            </label>
            <label>
              Display Name
              <input
                value={form.display_name}
                onChange={(e) => setForm((f) => ({ ...f, display_name: e.target.value }))}
                placeholder="Research Agent"
              />
            </label>
            <label>
              Controller ID
              <input
                required
                minLength={2}
                value={form.controller}
                onChange={(e) => setForm((f) => ({ ...f, controller: e.target.value }))}
              />
            </label>
            <button type="submit" className="dx-btn dx-btn-primary" disabled={busy}>
              Register Agent
            </button>
          </form>
        </Modal>
      ) : null}
    </AppShell>
  );
}
