import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert, XCircle } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { Modal } from '../components/Modal';
import { StatusBadge } from '../components/StatusBadge';
import type { ApprovalDecision, ApprovalRequest } from '../lib/api';
import { useAuth } from '../lib/authContext';

export function ApprovalsPage() {
  const { authenticated, apiGet, apiPost } = useAuth();
  const [pending, setPending] = useState<ApprovalRequest[]>([]);
  const [selected, setSelected] = useState<{
    approval: ApprovalRequest;
    decisions: ApprovalDecision[];
  } | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    approval: ApprovalRequest;
    choice: 'APPROVED' | 'REJECTED' | 'CANCELLED';
  } | null>(null);
  const [reason, setReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!authenticated) return;
    setError(null);
    try {
      const rows = await apiGet<ApprovalRequest[]>('/approvals/pending');
      setPending(rows);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load approvals');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  const inspectApproval = async (id: string) => {
    setError(null);
    try {
      const detail = await apiGet<{ approval: ApprovalRequest; decisions: ApprovalDecision[] }>(
        `/approvals/${id}`,
      );
      setSelected(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load approval detail');
    }
  };

  const submitDecision = async () => {
    if (!confirmAction) return;
    setBusy(true);
    setError(null);
    try {
      const { approval, choice } = confirmAction;
      if (choice === 'CANCELLED') {
        await apiPost(`/approvals/${approval.approval_id}/cancel`, { reason: reason || null });
      } else {
        await apiPost(`/approvals/${approval.approval_id}/decide`, {
          decision: choice,
          reason: reason || null,
        });
      }
      setConfirmAction(null);
      setReason('');
      await inspectApproval(approval.approval_id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval decision failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Human-in-the-Loop Approvals"
      subtitle="Single-use, expiring, parameter-bound human authorization gates. Approvals never auto-execute actions."
    >
      {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

      <div className="dx-toolbar">
        <span className="dx-muted-pill">{pending.length} pending approvals</span>
        <button type="button" className="dx-btn dx-btn-secondary" onClick={load} disabled={!authenticated}>
          <RefreshCw size={14} aria-hidden="true" /> Refresh
        </button>
      </div>

      {!authenticated ? (
        <div className="dx-card"><p>Authenticate as a controller on Identity & Keys to review approvals.</p></div>
      ) : (
        <div className="dx-grid-2">
          <section className="dx-card">
            <h2>Pending Queue</h2>
            {pending.length === 0 ? (
              <p className="dx-empty-inline">No pending human approvals.</p>
            ) : (
              <div className="dx-list">
                {pending.map((a) => (
                  <div key={a.approval_id} className="dx-list-row">
                    <div>
                      <strong>{a.agent_id} · {a.capability}</strong>
                      <small>{a.action} on {a.resource} · Policy {a.policy_id} v{a.policy_version}</small>
                      <small className="dx-mono">Params hash: {a.params_hash.slice(0, 18)}…</small>
                    </div>
                    <div className="dx-row-actions">
                      <StatusBadge status={a.status} />
                      <button
                        type="button"
                        className="dx-btn dx-btn-secondary"
                        onClick={() => inspectApproval(a.approval_id)}
                      >
                        Inspect
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="dx-card">
            <h2>Approval Context</h2>
            {!selected ? (
              <p className="dx-empty-inline">Select a pending approval to inspect its bound context and decide.</p>
            ) : (
              <>
                <div className="dx-row-actions" style={{ marginBottom: 12 }}>
                  <StatusBadge status={selected.approval.status} />
                  <StatusBadge status={selected.approval.risk_level} label={`RISK: ${selected.approval.risk_level}`} />
                </div>
                <dl className="dx-kv-list">
                  <div><dt>Approval ID</dt><dd className="dx-mono">{selected.approval.approval_id}</dd></div>
                  <div><dt>Agent / Controller</dt><dd>{selected.approval.agent_id} / {selected.approval.controller}</dd></div>
                  <div><dt>Delegation</dt><dd className="dx-mono">{selected.approval.delegation_id}</dd></div>
                  <div><dt>Policy Binding</dt><dd>{selected.approval.policy_id} v{selected.approval.policy_version}</dd></div>
                  <div><dt>Action / Resource</dt><dd>{selected.approval.action} on {selected.approval.resource}</dd></div>
                  <div><dt>Params Hash</dt><dd className="dx-mono">{selected.approval.params_hash}</dd></div>
                  <div><dt>Expires At</dt><dd>{new Date(selected.approval.expires_at).toLocaleString()}</dd></div>
                </dl>

                {selected.approval.status === 'PENDING' ? (
                  <div className="dx-row-actions" style={{ marginTop: 14 }}>
                    <button
                      type="button"
                      className="dx-btn dx-btn-primary"
                      onClick={() => setConfirmAction({ approval: selected.approval, choice: 'APPROVED' })}
                    >
                      <CheckCircle2 size={14} aria-hidden="true" /> Approve
                    </button>
                    <button
                      type="button"
                      className="dx-btn dx-btn-danger"
                      onClick={() => setConfirmAction({ approval: selected.approval, choice: 'REJECTED' })}
                    >
                      <XCircle size={14} aria-hidden="true" /> Reject
                    </button>
                    <button
                      type="button"
                      className="dx-btn dx-btn-secondary"
                      onClick={() => setConfirmAction({ approval: selected.approval, choice: 'CANCELLED' })}
                    >
                      Cancel
                    </button>
                  </div>
                ) : null}
              </>
            )}
          </section>
        </div>
      )}

      {confirmAction ? (
        <Modal
          title={`Confirm ${confirmAction.choice}`}
          subtitle="This decision is cryptographically authenticated and recorded permanently in the audit log."
          onClose={() => setConfirmAction(null)}
        >
          <div className="dx-alert dx-alert-warn">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>
              Action: <strong>{confirmAction.approval.action}</strong> on{' '}
              <code>{confirmAction.approval.resource}</code> for agent{' '}
              <strong>{confirmAction.approval.agent_id}</strong>
            </span>
          </div>
          <label className="dx-form" style={{ marginTop: 12 }}>
            Reason (optional)
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Document decision rationale"
            />
          </label>
          <div className="dx-row-actions" style={{ marginTop: 14 }}>
            <button type="button" className="dx-btn dx-btn-secondary" onClick={() => setConfirmAction(null)}>
              Back
            </button>
            <button
              type="button"
              className={`dx-btn ${confirmAction.choice === 'REJECTED' ? 'dx-btn-danger' : 'dx-btn-primary'}`}
              disabled={busy}
              onClick={submitDecision}
            >
              Confirm {confirmAction.choice}
            </button>
          </div>
        </Modal>
      ) : null}
    </AppShell>
  );
}
