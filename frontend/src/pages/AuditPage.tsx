import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link2, RefreshCw, Search } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { StatusBadge } from '../components/StatusBadge';
import {
  ApiError,
  type AuditEvent,
  type BlockchainEvent,
  type BlockchainTransaction,
  type Delegation,
} from '../lib/api';
import { useAuth } from '../lib/authContext';

export function AuditPage() {
  const { authenticated, apiGet, apiPost } = useAuth();
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [delegations, setDelegations] = useState<Delegation[]>([]);
  const [chainEvents, setChainEvents] = useState<BlockchainEvent[]>([]);
  const [chainAvailable, setChainAvailable] = useState<boolean | null>(null);
  const [selectedDelegationId, setSelectedDelegationId] = useState('');
  const [txResult, setTxResult] = useState<BlockchainTransaction | null>(null);
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!authenticated) return;
    setError(null);
    try {
      const [aud, dels] = await Promise.all([
        apiGet<AuditEvent[]>('/audit?limit=200'),
        apiGet<Delegation[]>('/delegations'),
      ]);
      setAudit(aud.slice().reverse());
      setDelegations(dels);
      try {
        const evs = await apiGet<BlockchainEvent[]>('/blockchain/events?limit=50');
        setChainEvents(evs);
        setChainAvailable(true);
      } catch (err) {
        if (err instanceof ApiError && err.status === 503) {
          setChainAvailable(false);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load audit log');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  const filteredAudit = useMemo(
    () =>
      audit.filter((a) =>
        JSON.stringify(a).toLowerCase().includes(query.toLowerCase()),
      ),
    [audit, query],
  );

  const anchorDelegation = async () => {
    if (!selectedDelegationId) return;
    setBusy(true);
    setError(null);
    try {
      const tx = await apiPost<BlockchainTransaction>(
        `/blockchain/delegations/${selectedDelegationId}/anchor`,
        {},
      );
      setTxResult(tx);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Anchoring failed');
    } finally {
      setBusy(false);
    }
  };

  const pollIndexer = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiPost('/blockchain/indexer/poll', {});
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Indexer poll failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppShell
      title="Audit Log & Blockchain Sync"
      subtitle="Searchable cryptographic audit history and optional on-chain DelegationRegistry anchoring."
    >
      {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

      {!authenticated ? (
        <div className="dx-card"><p>Authenticate on Identity & Keys to view audit logs and chain events.</p></div>
      ) : (
        <div className="dx-grid-2">
          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>Audit History ({filteredAudit.length})</h2>
                <p>Filter by agent, delegation, event type, or status.</p>
              </div>
              <button type="button" className="dx-btn dx-btn-secondary" onClick={load}>
                <RefreshCw size={14} aria-hidden="true" /> Refresh
              </button>
            </div>
            <div className="dx-search" style={{ marginBottom: 12 }}>
              <Search size={15} aria-hidden="true" />
              <input
                aria-label="Search audit events"
                placeholder="Search event, agent_id, delegation_id…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="dx-list">
              {filteredAudit.slice(0, 60).map((a, i) => (
                <div key={`${a.event}-${i}`} className="dx-list-row">
                  <div>
                    <strong className="dx-mono">{a.event}</strong>
                    <small className="dx-mono">
                      {Object.entries(a)
                        .filter(([k]) => k !== 'event' && k !== 'at' && k !== 'timestamp')
                        .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
                        .join(' · ')}
                    </small>
                  </div>
                  <small>{a.timestamp || (a.at ? new Date(a.at * 1000).toLocaleString() : '')}</small>
                </div>
              ))}
            </div>
          </section>

          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>On-Chain Bridge & Indexer</h2>
                <p>DelegationRegistry commitment anchoring and confirmed event indexing.</p>
              </div>
              <StatusBadge
                status={chainAvailable ? 'ACTIVE' : 'PENDING'}
                label={chainAvailable ? 'RPC CONNECTED' : 'RPC NOT CONFIGURED'}
              />
            </div>

            {chainAvailable === false ? (
              <p className="dx-empty-inline">
                Blockchain RPC is not configured on the backend (`503`). Configure `DELEGATE_X_RPC_URL` and `DELEGATE_X_CONTRACT_ADDRESS` to anchor delegations on-chain.
              </p>
            ) : (
              <>
                <div className="dx-form">
                  <label>
                    Delegation to Anchor
                    <select value={selectedDelegationId} onChange={(e) => setSelectedDelegationId(e.target.value)}>
                      <option value="">Select delegation</option>
                      {delegations.map((d) => (
                        <option key={d.delegation_id} value={d.delegation_id}>
                          {d.issuer} → {d.subject} ({d.delegation_id.slice(0, 8)}…)
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="dx-row-actions">
                    <button type="button" className="dx-btn dx-btn-primary" disabled={busy || !selectedDelegationId} onClick={anchorDelegation}>
                      <Link2 size={14} aria-hidden="true" /> Anchor On-Chain
                    </button>
                    <button type="button" className="dx-btn dx-btn-secondary" disabled={busy} onClick={pollIndexer}>
                      <RefreshCw size={14} aria-hidden="true" /> Poll Events
                    </button>
                  </div>
                </div>
                {txResult ? (
                  <div className="dx-eval-box">
                    <StatusBadge status={txResult.status} />
                    <p className="dx-mono">tx_hash: {txResult.tx_hash || 'pending'} · confs: {txResult.confirmations}</p>
                  </div>
                ) : null}
                <h3 className="dx-divider-top">Indexed Chain Events ({chainEvents.length})</h3>
                <div className="dx-list">
                  {chainEvents.map((ev) => (
                    <div key={ev.event_id} className="dx-list-row">
                      <div>
                        <strong>{ev.event_name}</strong>
                        <small className="dx-mono">Block #{ev.block_number} · {ev.tx_hash.slice(0, 14)}…</small>
                      </div>
                      <StatusBadge status={ev.confirmed ? 'CONFIRMED' : 'PENDING'} />
                    </div>
                  ))}
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </AppShell>
  );
}
