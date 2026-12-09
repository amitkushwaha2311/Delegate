import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { FileCheck2, GitBranch, Plus, Search, ShieldAlert } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { Modal } from '../components/Modal';
import { StatusBadge } from '../components/StatusBadge';
import type { Agent, Delegation } from '../lib/api';
import { useAuth } from '../lib/authContext';

function computeEffectiveStatus(d: Delegation, byId: Map<string, Delegation>): string {
  if (d.revoked) return 'REVOKED';
  if (d.expires_at * 1000 <= Date.now()) return 'EXPIRED';
  let parentId = d.parent_id;
  const seen = new Set<string>();
  while (parentId && !seen.has(parentId)) {
    seen.add(parentId);
    const parent = byId.get(parentId);
    if (!parent) break;
    if (parent.revoked) return 'REVOKED';
    if (parent.expires_at * 1000 <= Date.now()) return 'EXPIRED';
    parentId = parent.parent_id;
  }
  return 'ACTIVE';
}

export function DelegationsPage() {
  const { authenticated, activeKey, apiGet, apiPost } = useAuth();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [delegations, setDelegations] = useState<Delegation[]>([]);
  const [query, setQuery] = useState('');
  const [showIssue, setShowIssue] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<Delegation | null>(null);
  const [issuedCred, setIssuedCred] = useState<Record<string, unknown> | null>(null);
  const [credVerification, setCredVerification] = useState<Record<string, unknown> | null>(null);
  const [form, setForm] = useState({
    issuer: '',
    subject: '',
    capabilities: 'read:docs, delegation:delegate',
    ttl_seconds: '3600',
    parent_id: '',
  });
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
      setError(err instanceof Error ? err.message : 'Failed to load delegations');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  const byId = useMemo(() => new Map(delegations.map((d) => [d.delegation_id, d])), [delegations]);
  const childrenByParent = useMemo(() => {
    const m = new Map<string, Delegation[]>();
    for (const d of delegations) {
      const key = d.parent_id || '__root__';
      const arr = m.get(key) || [];
      arr.push(d);
      m.set(key, arr);
    }
    return m;
  }, [delegations]);

  const filtered = useMemo(
    () =>
      delegations.filter((d) =>
        `${d.delegation_id} ${d.issuer} ${d.subject} ${d.capabilities.join(' ')}`
          .toLowerCase()
          .includes(query.toLowerCase()),
      ),
    [delegations, query],
  );

  const handleIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiPost('/delegations', {
        issuer: form.issuer,
        subject: form.subject,
        capabilities: form.capabilities.split(',').map((s) => s.trim()).filter(Boolean),
        ttl_seconds: Number(form.ttl_seconds),
        parent_id: form.parent_id || null,
      });
      setShowIssue(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delegation issuance failed');
    } finally {
      setBusy(false);
    }
  };

  const confirmRevoke = async () => {
    if (!revokeTarget) return;
    setBusy(true);
    setError(null);
    try {
      await apiPost(`/delegations/${revokeTarget.delegation_id}/revoke`, {});
      setRevokeTarget(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed');
    } finally {
      setBusy(false);
    }
  };

  const issueAndVerifyCredential = async (delegationId: string) => {
    setBusy(true);
    setError(null);
    try {
      const cred = await apiPost<Record<string, unknown>>('/credentials/issue', {
        delegation_id: delegationId,
      });
      setIssuedCred(cred);
      const ver = await apiPost<Record<string, unknown>>('/credentials/verify', {
        credential: cred,
      });
      setCredVerification(ver);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Credential operation failed');
    } finally {
      setBusy(false);
    }
  };

  const renderTree = (parentKey: string, depth = 0): React.ReactNode => {
    const nodes = childrenByParent.get(parentKey) || [];
    if (nodes.length === 0) return null;
    return (
      <ul className="dx-tree" style={{ paddingLeft: depth === 0 ? 0 : 20 }}>
        {nodes.map((d) => {
          const eff = computeEffectiveStatus(d, byId);
          return (
            <li key={d.delegation_id} className="dx-tree-node">
              <div className="dx-tree-card">
                <div>
                  <strong>{d.issuer} → {d.subject}</strong>
                  <small className="dx-mono">{d.delegation_id.slice(0, 12)}… · expires {new Date(d.expires_at * 1000).toLocaleString()}</small>
                  <div className="dx-tag-row">
                    {d.capabilities.map((c) => (
                      <span key={c} className="dx-tag">{c}</span>
                    ))}
                  </div>
                </div>
                <div className="dx-row-actions">
                  <StatusBadge status={eff} label={d.revoked ? 'REVOKED' : eff === 'REVOKED' ? 'ANCESTOR REVOKED' : eff} />
                  <button
                    type="button"
                    className="dx-btn dx-btn-secondary"
                    disabled={busy}
                    onClick={() => issueAndVerifyCredential(d.delegation_id)}
                  >
                    <FileCheck2 size={14} aria-hidden="true" /> VC
                  </button>
                  {eff === 'ACTIVE' ? (
                    <button
                      type="button"
                      className="dx-btn dx-btn-danger"
                      disabled={busy}
                      onClick={() => setRevokeTarget(d)}
                    >
                      Revoke
                    </button>
                  ) : null}
                </div>
              </div>
              {renderTree(d.delegation_id, depth + 1)}
            </li>
          );
        })}
      </ul>
    );
  };

  return (
    <AppShell
      title="Delegations & Hierarchy"
      subtitle="Attenuated parent-child grants, ancestor revocation cascades, and W3C VCDM 2.0 / UCAN-aligned credentials."
    >
      {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

      <div className="dx-toolbar">
        <div className="dx-search">
          <Search size={15} aria-hidden="true" />
          <input
            aria-label="Search delegations"
            placeholder="Filter by agent, capability, or ID…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <button
          type="button"
          className="dx-btn dx-btn-primary"
          disabled={!authenticated}
          onClick={() => setShowIssue(true)}
        >
          <Plus size={14} aria-hidden="true" /> Issue Delegation
        </button>
      </div>

      {!authenticated ? (
        <div className="dx-card"><p>Authenticate on Identity & Keys to manage delegations.</p></div>
      ) : (
        <>
          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>Delegation Tree</h2>
                <p>Root grants require controller PoP; child grants require issuing agent PoP.</p>
              </div>
              <GitBranch size={18} aria-hidden="true" />
            </div>
            {delegations.length === 0 ? (
              <p className="dx-empty-inline">No delegations issued yet.</p>
            ) : query.trim() ? (
              <div className="dx-list">
                {filtered.map((d) => (
                  <div key={d.delegation_id} className="dx-list-row">
                    <div>
                      <strong>{d.issuer} → {d.subject}</strong>
                      <small className="dx-mono">{d.delegation_id}</small>
                    </div>
                    <StatusBadge status={computeEffectiveStatus(d, byId)} />
                  </div>
                ))}
              </div>
            ) : (
              renderTree('__root__')
            )}
          </section>

          {issuedCred ? (
            <section className="dx-card" style={{ marginTop: 16 }}>
              <div className="dx-card-head">
                <div>
                  <h2>Portable Credential (W3C VCDM 2.0 / UCAN-Aligned)</h2>
                  <p>Verified offline-ready structure (no private key material included).</p>
                </div>
                {credVerification ? (
                  <StatusBadge status={credVerification.valid ? 'ACTIVE' : 'REVOKED'} label={credVerification.valid ? 'VERIFIED' : 'INVALID'} />
                ) : null}
              </div>
              <pre className="dx-pre">{JSON.stringify(issuedCred, null, 2)}</pre>
            </section>
          ) : null}
        </>
      )}

      {showIssue ? (
        <Modal
          title="Issue Delegation"
          subtitle={`Caller PoP identity: ${activeKey?.ownerType}:${activeKey?.ownerId}`}
          onClose={() => setShowIssue(false)}
        >
          <form onSubmit={handleIssue} className="dx-form">
            <label>
              Issuer Agent
              <select required value={form.issuer} onChange={(e) => setForm((f) => ({ ...f, issuer: e.target.value }))}>
                <option value="">Select issuer</option>
                {agents.map((a) => (
                  <option key={a.agent_id} value={a.agent_id}>{a.agent_id}</option>
                ))}
              </select>
            </label>
            <label>
              Subject Agent
              <select required value={form.subject} onChange={(e) => setForm((f) => ({ ...f, subject: e.target.value }))}>
                <option value="">Select subject</option>
                {agents.map((a) => (
                  <option key={a.agent_id} value={a.agent_id}>{a.agent_id}</option>
                ))}
              </select>
            </label>
            <label>
              Capabilities (comma-separated exact namespace:action)
              <input
                required
                value={form.capabilities}
                onChange={(e) => setForm((f) => ({ ...f, capabilities: e.target.value }))}
              />
            </label>
            <label>
              TTL (seconds)
              <input
                type="number"
                min={1}
                max={86400}
                value={form.ttl_seconds}
                onChange={(e) => setForm((f) => ({ ...f, ttl_seconds: e.target.value }))}
              />
            </label>
            <label>
              Parent Delegation (empty = root grant)
              <select value={form.parent_id} onChange={(e) => setForm((f) => ({ ...f, parent_id: e.target.value }))}>
                <option value="">Root delegation (requires controller key)</option>
                {delegations.filter((d) => !d.revoked).map((d) => (
                  <option key={d.delegation_id} value={d.delegation_id}>
                    {d.issuer} → {d.subject} ({d.delegation_id.slice(0, 8)}…)
                  </option>
                ))}
              </select>
            </label>
            <button type="submit" className="dx-btn dx-btn-primary" disabled={busy}>
              Issue Delegation
            </button>
          </form>
        </Modal>
      ) : null}

      {revokeTarget ? (
        <Modal
          title="Confirm Delegation Revocation"
          subtitle="Revoking a delegation immediately invalidates all descendant delegations."
          onClose={() => setRevokeTarget(null)}
        >
          <div className="dx-alert dx-alert-warn">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>Revoke {revokeTarget.issuer} → {revokeTarget.subject} ({revokeTarget.delegation_id.slice(0, 12)}…)?</span>
          </div>
          <div className="dx-row-actions">
            <button type="button" className="dx-btn dx-btn-secondary" onClick={() => setRevokeTarget(null)}>
              Cancel
            </button>
            <button type="button" className="dx-btn dx-btn-danger" disabled={busy} onClick={confirmRevoke}>
              Confirm Revoke
            </button>
          </div>
        </Modal>
      ) : null}
    </AppShell>
  );
}
