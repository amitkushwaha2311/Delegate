import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowRight, CheckCircle2, KeyRound, LogIn, RefreshCw, ShieldAlert, Trash2, UserPlus, Wallet } from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { Modal } from '../components/Modal';
import { StatusBadge } from '../components/StatusBadge';
import { useAuth } from '../lib/authContext';
import type { OwnerType, StoredKeyEntry } from '../lib/crypto';

declare global {
  interface Window {
    ethereum?: {
      request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
    };
  }
}

export function AuthPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    activeKey,
    enrolledKeys,
    authenticated,
    webCryptoSupported,
    persistenceMode,
    busy,
    bootstrapController,
    enrollNewKey,
    verifyAndActivateKey,
    revokeAndClearKey,
    signOut,
    apiPost,
  } = useAuth();

  const initialMode = searchParams.get('mode') === 'signin' ? 'signin' : 'signup';
  const [authTab, setAuthTab] = useState<'signup' | 'signin'>(initialMode);

  useEffect(() => {
    const m = searchParams.get('mode');
    if (m === 'signin' || m === 'signup') {
      setAuthTab(m);
    }
  }, [searchParams]);

  const switchTab = (tab: 'signup' | 'signin') => {
    setAuthTab(tab);
    setSearchParams({ mode: tab }, { replace: true });
    setFeedback(null);
  };

  const [ctrlId, setCtrlId] = useState('demo-org');
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [enrollType, setEnrollType] = useState<OwnerType>('controller');
  const [enrollOwnerId, setEnrollOwnerId] = useState('demo-org');
  const [rotateTarget, setRotateTarget] = useState('');
  const [walletOwnerType, setWalletOwnerType] = useState<OwnerType>('controller');
  const [walletOwnerId, setWalletOwnerId] = useState('demo-org');
  const [walletAddr, setWalletAddr] = useState('');
  const [revokeConfirmId, setRevokeConfirmId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const rec = await bootstrapController(ctrlId, bootstrapToken);
      setBootstrapToken('');
      setFeedback({
        kind: 'ok',
        text: `Controller identity ${rec.owner_id} enrolled and verified (key ${rec.key_id.slice(0, 8)}…).`,
      });
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Bootstrap enrollment failed' });
    }
  };

  const handleSignInKey = async (entry: StoredKeyEntry) => {
    setFeedback(null);
    try {
      await verifyAndActivateKey(entry);
      setFeedback({
        kind: 'ok',
        text: `Verified ${entry.ownerType}:${entry.ownerId}. Redirecting to workspace…`,
      });
      navigate('/app');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Authentication verification failed';
      setFeedback({
        kind: 'err',
        text: `${msg}. If this key was revoked or rotated, enroll a new controller key in Sign Up.`,
      });
    }
  };

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const rec = await enrollNewKey(enrollType, enrollOwnerId, rotateTarget || null);
      setRotateTarget('');
      setFeedback({
        kind: 'ok',
        text: `Enrolled new ${rec.owner_type} key ${rec.key_id}.`,
      });
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Enrollment failed' });
    }
  };

  const handleConnectAndBindWallet = async () => {
    setFeedback(null);
    if (!window.ethereum) {
      setFeedback({ kind: 'err', text: 'No EIP-1193 browser wallet detected (window.ethereum).' });
      return;
    }
    try {
      const accounts = (await window.ethereum.request({ method: 'eth_requestAccounts' })) as string[];
      const address = accounts?.[0];
      if (!address) throw new Error('Wallet returned no accounts.');
      setWalletAddr(address);

      const chal = await apiPost<{ challenge_id: string; message: string }>(
        '/blockchain/identities/challenge',
        {
          owner_type: walletOwnerType,
          owner_id: walletOwnerId.trim(),
          evm_address: address,
        },
      );
      const signature = (await window.ethereum.request({
        method: 'personal_sign',
        params: [chal.message, address],
      })) as string;

      await apiPost('/blockchain/identities/associate', {
        owner_type: walletOwnerType,
        owner_id: walletOwnerId.trim(),
        evm_address: address,
        verification_mode: 'evm_signed_challenge',
        challenge_id: chal.challenge_id,
        evm_signature: signature,
      });
      setFeedback({
        kind: 'ok',
        text: `Bound EVM address ${address} to ${walletOwnerType}:${walletOwnerId} via EIP-191 challenge.`,
      });
    } catch (err) {
      setFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Wallet binding failed' });
    }
  };

  return (
    <AppShell
      title="Identity & Key Custody"
      subtitle="Passwordless Ed25519 controller enrollment, challenge-response sign-in, and non-extractable IndexedDB custody."
    >
      {webCryptoSupported === false ? (
        <div className="dx-alert dx-alert-err" role="alert">
          <ShieldAlert size={16} aria-hidden="true" />
          <span>
            Web Crypto Ed25519 is not supported in this browser. Use a modern Chromium/Firefox/Safari browser for non-extractable key custody.
          </span>
        </div>
      ) : null}

      {feedback ? (
        <div className={`dx-alert ${feedback.kind === 'ok' ? 'dx-alert-ok' : 'dx-alert-err'}`} role="status">
          <span>{feedback.text}</span>
          {authenticated && feedback.kind === 'ok' ? (
            <button type="button" className="dx-btn dx-btn-primary" onClick={() => navigate('/app')}>
              <span>Open Workspace</span>
              <ArrowRight size={14} aria-hidden="true" />
            </button>
          ) : null}
        </div>
      ) : null}

      {/* Sign Up / Sign In Switcher */}
      <div className="dx-auth-tabs" role="tablist" aria-label="Authentication mode">
        <button
          type="button"
          role="tab"
          aria-selected={authTab === 'signup'}
          className={`dx-auth-tab ${authTab === 'signup' ? 'active' : ''}`}
          onClick={() => switchTab('signup')}
        >
          <UserPlus size={15} aria-hidden="true" />
          <span>Sign Up · Enroll Controller</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={authTab === 'signin'}
          className={`dx-auth-tab ${authTab === 'signin' ? 'active' : ''}`}
          onClick={() => switchTab('signin')}
        >
          <LogIn size={15} aria-hidden="true" />
          <span>Sign In · Existing Identity ({enrolledKeys.length})</span>
        </button>
      </div>

      <div className="dx-grid-2">
        {authTab === 'signup' ? (
          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>Establish your identity.</h2>
                <p>Create a verifiable controller identity to securely manage AI agents and delegated authority.</p>
              </div>
              <UserPlus size={18} aria-hidden="true" />
            </div>
            <p className="dx-hint">
              DELEGATE-X uses cryptographic Ed25519 keys instead of passwords. Your private key is generated
              locally as a non-extractable WebCrypto <code>CryptoKey</code> in <code>IndexedDB</code>—never
              stored in <code>localStorage</code> and never transmitted to the server.
            </p>
            <form onSubmit={handleBootstrap} className="dx-form">
              <label>
                Controller ID
                <input
                  required
                  value={ctrlId}
                  onChange={(e) => setCtrlId(e.target.value)}
                  placeholder="demo-org"
                />
              </label>
              <label>
                Single-Use Bootstrap Token
                <input
                  required
                  type="password"
                  value={bootstrapToken}
                  onChange={(e) => setBootstrapToken(e.target.value)}
                  placeholder="Paste operator-issued token"
                />
              </label>
              <p className="dx-hint">
                Mint locally: <code>python -m delegate_x.bootstrap_cli --controller {ctrlId || 'demo-org'}</code>
              </p>
              <div className="dx-row-actions">
                <button type="submit" className="dx-btn dx-btn-primary" disabled={busy || webCryptoSupported === false}>
                  {busy ? 'Generating & Enrolling…' : 'Generate Ed25519 Key & Enroll'}
                </button>
                <button type="button" className="dx-btn dx-btn-secondary" onClick={() => switchTab('signin')}>
                  Already enrolled? Sign In
                </button>
              </div>
            </form>
          </section>
        ) : (
          <section className="dx-card">
            <div className="dx-card-head">
              <div>
                <h2>Welcome back.</h2>
                <p>Verify your controller identity and access your DELEGATE-X control plane.</p>
              </div>
              <LogIn size={18} aria-hidden="true" />
            </div>

            {enrolledKeys.length === 0 ? (
              <div className="dx-empty-box">
                <p>
                  No non-extractable Ed25519 keys were found in this browser&apos;s IndexedDB keystore.
                  If you cleared site data or are using a new device, enroll a controller key first.
                </p>
                <button type="button" className="dx-btn dx-btn-primary" onClick={() => switchTab('signup')}>
                  <UserPlus size={14} aria-hidden="true" /> Go to Sign Up
                </button>
              </div>
            ) : (
              <div className="dx-list">
                {enrolledKeys.map((k) => {
                  const isCurrent = activeKey?.keyId === k.keyId && authenticated;
                  return (
                    <div key={k.keyId} className="dx-list-row">
                      <div>
                        <strong>{k.ownerType}:{k.ownerId}</strong>
                        <small className="dx-mono">{k.keyId}</small>
                        <small className="dx-mono">pub: {k.publicKeyB64.slice(0, 18)}…</small>
                      </div>
                      <div className="dx-row-actions">
                        {isCurrent ? (
                          <button type="button" className="dx-btn dx-btn-primary" onClick={() => navigate('/app')}>
                            <span>Enter Workspace</span>
                            <ArrowRight size={14} aria-hidden="true" />
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="dx-btn dx-btn-primary"
                            disabled={busy}
                            onClick={() => handleSignInKey(k)}
                          >
                            <CheckCircle2 size={14} aria-hidden="true" /> Verify &amp; Sign In
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}

        <section className="dx-card">
          <div className="dx-card-head">
            <div>
              <h2>Active Session &amp; Key Custody</h2>
              <p>Per-request <code>X-DELEGATE-*</code> Ed25519 PoP (no bearer tokens).</p>
            </div>
            <StatusBadge status={authenticated ? 'ACTIVE' : 'PENDING'} label={authenticated ? 'AUTHENTICATED' : 'UNAUTHENTICATED'} />
          </div>

          <dl className="dx-kv-list">
            <div>
              <dt>Key Storage</dt>
              <dd>{persistenceMode === 'indexeddb' ? 'IndexedDB (non-extractable CryptoKey)' : 'Memory-only (re-enroll on reload)'}</dd>
            </div>
            <div>
              <dt>Active Identity</dt>
              <dd>{activeKey ? `${activeKey.ownerType}:${activeKey.ownerId}` : 'None'}</dd>
            </div>
            <div>
              <dt>Active Key ID</dt>
              <dd className="dx-mono">{activeKey ? activeKey.keyId : '—'}</dd>
            </div>
            <div>
              <dt>Public Key (b64u)</dt>
              <dd className="dx-mono">{activeKey ? `${activeKey.publicKeyB64.slice(0, 22)}…` : '—'}</dd>
            </div>
          </dl>

          {authenticated ? (
            <div className="dx-row-actions">
              <button type="button" className="dx-btn dx-btn-primary" onClick={() => navigate('/app')}>
                <span>Continue to Workspace</span>
                <ArrowRight size={14} aria-hidden="true" />
              </button>
              <button type="button" className="dx-btn dx-btn-secondary" onClick={signOut}>
                Sign Out (Keep Key)
              </button>
            </div>
          ) : null}
        </section>
      </div>

      <div className="dx-grid-2">
        <section className="dx-card">
          <div className="dx-card-head">
            <div>
              <h2>Enrolled Browser Keys ({enrolledKeys.length})</h2>
              <p>Private keys stay inside Web Crypto and never leave this browser.</p>
            </div>
          </div>

          {enrolledKeys.length === 0 ? (
            <p className="dx-empty-inline">No browser keys stored yet. Use Sign Up above to enroll.</p>
          ) : (
            <div className="dx-list">
              {enrolledKeys.map((k) => {
                const isCurrent = activeKey?.keyId === k.keyId && authenticated;
                return (
                  <div key={k.keyId} className="dx-list-row">
                    <div>
                      <strong>{k.ownerType}:{k.ownerId}</strong>
                      <small className="dx-mono">{k.keyId}</small>
                    </div>
                    <div className="dx-row-actions">
                      {isCurrent ? (
                        <StatusBadge status="ACTIVE" />
                      ) : (
                        <button
                          type="button"
                          className="dx-btn dx-btn-secondary"
                          onClick={() => handleSignInKey(k)}
                        >
                          <CheckCircle2 size={14} aria-hidden="true" /> Verify &amp; Activate
                        </button>
                      )}
                      {authenticated ? (
                        <button
                          type="button"
                          className="dx-btn dx-btn-danger"
                          onClick={() => setRevokeConfirmId(k.keyId)}
                          aria-label={`Revoke key ${k.keyId}`}
                        >
                          <Trash2 size={14} aria-hidden="true" />
                        </button>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {authenticated ? (
            <form onSubmit={handleEnroll} className="dx-form dx-divider-top">
              <h3>Enroll Additional / Rotate Key</h3>
              <div className="dx-form-row">
                <label>
                  Owner Type
                  <select value={enrollType} onChange={(e) => setEnrollType(e.target.value as OwnerType)}>
                    <option value="controller">controller</option>
                    <option value="agent">agent</option>
                  </select>
                </label>
                <label>
                  Owner ID
                  <input
                    required
                    value={enrollOwnerId}
                    onChange={(e) => setEnrollOwnerId(e.target.value)}
                  />
                </label>
              </div>
              <label>
                Rotate Previous Key ID (optional)
                <input
                  value={rotateTarget}
                  onChange={(e) => setRotateTarget(e.target.value)}
                  placeholder="Leave blank to keep existing keys active"
                />
              </label>
              <button type="submit" className="dx-btn dx-btn-secondary" disabled={busy}>
                <RefreshCw size={14} aria-hidden="true" /> Enroll / Rotate Browser Key
              </button>
            </form>
          ) : null}
        </section>

        <section className="dx-card">
          <div className="dx-card-head">
            <div>
              <h2>EVM Wallet Binding (EIP-191)</h2>
              <p>Sign a backend challenge via <code>window.ethereum</code>; private wallet keys never enter DELEGATE-X.</p>
            </div>
            <Wallet size={18} aria-hidden="true" />
          </div>
          <div className="dx-form">
            <div className="dx-form-row">
              <label>
                Owner Type
                <select value={walletOwnerType} onChange={(e) => setWalletOwnerType(e.target.value as OwnerType)}>
                  <option value="controller">controller</option>
                  <option value="agent">agent</option>
                </select>
              </label>
              <label>
                Owner ID
                <input value={walletOwnerId} onChange={(e) => setWalletOwnerId(e.target.value)} />
              </label>
            </div>
            {walletAddr ? (
              <p className="dx-mono dx-hint">Connected: {walletAddr}</p>
            ) : null}
            <button
              type="button"
              className="dx-btn dx-btn-primary"
              disabled={!authenticated || busy}
              onClick={handleConnectAndBindWallet}
            >
              <KeyRound size={14} aria-hidden="true" /> Connect Wallet &amp; Bind EIP-191
            </button>
            {!authenticated ? (
              <p className="dx-hint">Authenticate with an Ed25519 key first to request an EVM challenge.</p>
            ) : null}
          </div>
        </section>
      </div>

      {revokeConfirmId ? (
        <Modal
          title="Revoke Ed25519 Key?"
          subtitle="Revoked keys immediately fail all API authentication requests while remaining available for historical audit verification."
          onClose={() => setRevokeConfirmId(null)}
        >
          <p className="dx-mono">{revokeConfirmId}</p>
          <div className="dx-row-actions">
            <button type="button" className="dx-btn dx-btn-secondary" onClick={() => setRevokeConfirmId(null)}>
              Cancel
            </button>
            <button
              type="button"
              className="dx-btn dx-btn-danger"
              onClick={async () => {
                const target = revokeConfirmId;
                setRevokeConfirmId(null);
                await revokeAndClearKey(target);
              }}
            >
              Confirm Revoke
            </button>
          </div>
        </Modal>
      ) : null}
    </AppShell>
  );
}
