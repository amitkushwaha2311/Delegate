import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import {
  Activity,
  Bot,
  Check,
  CheckSquare,
  Cpu,
  GitBranch,
  KeyRound,
  Link2,
  RefreshCw,
  Scale,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';
import { AppShell } from '../components/AppShell';
import { SafeImage } from '../components/SafeImage';
import { StatusBadge } from '../components/StatusBadge';
import {
  ApiError,
  publicRequest,
  type Agent,
  type ApprovalRequest,
  type AuditEvent,
  type BlockchainEvent,
  type Delegation,
  type PolicyEvaluation,
  type ToolDefinition,
} from '../lib/api';
import { useAuth } from '../lib/authContext';

gsap.registerPlugin(ScrollTrigger);

function AgentNetworkGraph({
  controllerId,
  agents,
  delegations,
}: {
  controllerId: string;
  agents: Agent[];
  delegations: Delegation[];
}) {
  if (agents.length === 0) {
    return (
      <div className="dx-empty-box">
        <p>No registered agents yet. Seed demo agents or enroll an agent to inspect live parent-child delegation boundaries.</p>
      </div>
    );
  }

  const W = 560;
  const H = 220;
  const displayedAgents = agents.slice(0, 6);
  const rootY = 44;
  const agentY = 154;
  const stepX = W / (displayedAgents.length + 1);

  const posMap = new Map<string, { x: number; y: number }>();
  posMap.set(controllerId, { x: W / 2, y: rootY });
  displayedAgents.forEach((a, i) => {
    posMap.set(a.agent_id, { x: stepX * (i + 1), y: agentY });
  });

  const nowMs = Date.now();
  const visibleDelegations = delegations.filter(
    (d) => posMap.has(d.issuer) && posMap.has(d.subject),
  );

  return (
    <div className="dx-network-wrap">
      <svg
        className="dx-network-svg"
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label="Agent delegation network graph"
      >
        <defs>
          <marker id="dx-arrow-active" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="#A69A77" />
          </marker>
          <marker id="dx-arrow-revoked" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="#C96B6B" />
          </marker>
        </defs>

        {[55, 110, 165].map((y) => (
          <line key={y} x1={12} y1={y} x2={W - 12} y2={y} stroke="rgba(210, 204, 183, 0.08)" strokeWidth={1} />
        ))}

        {displayedAgents.map((a) => {
          const p = posMap.get(a.agent_id)!;
          return (
            <line
              key={`ctrl-${a.agent_id}`}
              x1={W / 2}
              y1={rootY + 18}
              x2={p.x}
              y2={p.y - 22}
              stroke="rgba(210, 204, 183, 0.24)"
              strokeWidth={1.2}
              strokeDasharray="4 4"
            />
          );
        })}

        {visibleDelegations.map((d) => {
          const from = posMap.get(d.issuer)!;
          const to = posMap.get(d.subject)!;
          const isRevoked = Boolean(d.revoked) || d.expires_at * 1000 <= nowMs;
          const midX = (from.x + to.x) / 2;
          const ctrlY = from.y === to.y ? from.y - 44 : (from.y + to.y) / 2;
          const path = `M ${from.x} ${from.y} Q ${midX} ${ctrlY} ${to.x} ${to.y - 22}`;
          return (
            <g key={d.delegation_id}>
              <path
                d={path}
                fill="none"
                stroke={isRevoked ? '#C96B6B' : '#A69A77'}
                strokeWidth={2}
                strokeDasharray={isRevoked ? '5 4' : undefined}
                markerEnd={isRevoked ? 'url(#dx-arrow-revoked)' : 'url(#dx-arrow-active)'}
              />
              <text
                x={midX}
                y={ctrlY - 4}
                textAnchor="middle"
                fill={isRevoked ? '#C96B6B' : '#B2AEA3'}
                fontSize="9"
                fontFamily="Gt Pressura Mono, DM Mono, monospace"
              >
                {d.capabilities.slice(0, 2).join(', ')}
              </text>
            </g>
          );
        })}

        <g transform={`translate(${W / 2}, ${rootY})`}>
          <rect
            x={-76}
            y={-18}
            width={152}
            height={36}
            rx={10}
            fill="#1D1E1A"
            stroke="#A69A77"
            strokeWidth={1.4}
          />
          <text x={0} y={-1} textAnchor="middle" fill="#B2AEA3" fontSize="8.5" fontFamily="Gt Pressura Mono, DM Mono, monospace">
            CONTROLLER
          </text>
          <text x={0} y={12} textAnchor="middle" fill="#F2EFE6" fontSize="11" fontWeight="600">
            {controllerId}
          </text>
        </g>

        {displayedAgents.map((a) => {
          const p = posMap.get(a.agent_id)!;
          const activeCount = delegations.filter(
            (d) => (d.subject === a.agent_id || d.issuer === a.agent_id) && !d.revoked && d.expires_at * 1000 > nowMs,
          ).length;
          const revokedOnly =
            activeCount === 0 &&
            delegations.some((d) => (d.subject === a.agent_id || d.issuer === a.agent_id) && d.revoked);
          const stroke = revokedOnly ? '#C96B6B' : activeCount > 0 ? '#697C68' : 'rgba(210, 204, 183, 0.35)';
          return (
            <g key={a.agent_id} transform={`translate(${p.x}, ${p.y})`}>
              <rect
                x={-68}
                y={-22}
                width={136}
                height={44}
                rx={10}
                fill="#171815"
                stroke={stroke}
                strokeWidth={1.3}
              />
              <circle cx={-54} cy={-7} r={3.5} fill={stroke} />
              <text x={-45} y={-4} fill="#F2EFE6" fontSize="10.5" fontWeight="600">
                {a.agent_id.slice(0, 16)}
              </text>
              <text x={-54} y={12} fill="#77766E" fontSize="8.5" fontFamily="Gt Pressura Mono, DM Mono, monospace">
                {revokedOnly ? 'REVOKED' : `${activeCount} active edge${activeCount === 1 ? '' : 's'}`}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function DashboardPage() {
  const { authenticated, activeKey, enrolledKeys: storedKeys, persistenceMode, apiGet, apiPost } = useAuth();
  const scrollRootRef = useRef<HTMLDivElement | null>(null);
  const [healthOk, setHealthOk] = useState<boolean | null>(null);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [delegations, setDelegations] = useState<Delegation[]>([]);
  const [decisions, setDecisions] = useState<PolicyEvaluation[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<ApprovalRequest[]>([]);
  const [tools, setTools] = useState<ToolDefinition[]>([]);
  const [chainEvents, setChainEvents] = useState<BlockchainEvent[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [chainStatus, setChainStatus] = useState<string>('Checking…');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      const h = await publicRequest<{ status: string }>('/health');
      setHealthOk(h.status === 'ok');
    } catch {
      setHealthOk(false);
    }

    if (!authenticated) return;

    try {
      const [a, d, dec, app, toolRows, aud] = await Promise.all([
        apiGet<Agent[]>('/agents'),
        apiGet<Delegation[]>('/delegations'),
        apiGet<PolicyEvaluation[]>('/policy/decisions'),
        apiGet<ApprovalRequest[]>('/approvals/pending'),
        apiGet<ToolDefinition[]>('/tools'),
        apiGet<AuditEvent[]>('/audit?limit=30'),
      ]);
      setAgents(a);
      setDelegations(d);
      setDecisions(dec);
      setPendingApprovals(app);
      setTools(toolRows);
      setAudit(aud.slice().reverse());

      try {
        const evs = await apiGet<BlockchainEvent[]>('/blockchain/events?limit=5');
        setChainEvents(evs);
        setChainStatus(`Connected (${evs.length} indexed events)`);
      } catch (chainErr) {
        setChainEvents([]);
        if (chainErr instanceof ApiError && chainErr.status === 503) {
          setChainStatus('Unavailable (RPC / Anvil not configured)');
        } else {
          setChainStatus('Unavailable');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load workspace');
    }
  }, [apiGet, authenticated]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!authenticated || !scrollRootRef.current) return undefined;
    const mm = gsap.matchMedia();
    const ctx = gsap.context(() => {
      // Desktop: Pinned multi-stage scrubbed timelines + counter-parallax + moving masks
      mm.add('(min-width: 1024px) and (prefers-reduced-motion: no-preference)', () => {
        // 1. Hero overview scrub
        gsap.fromTo(
          '#sec-overview .dx-sd-clip-box',
          { clipPath: 'inset(14% 12% 14% 12% round 16px)', scale: 1.22, rotate: -4, y: 20 },
          {
            clipPath: 'inset(0% 0% 0% 0% round 12px)',
            scale: 1,
            rotate: 0,
            y: -48,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-overview',
              start: 'top 80px',
              end: 'bottom top',
              scrub: 0.6,
            },
          },
        );
        gsap.fromTo(
          '#sec-overview .dx-sd-display',
          { x: -16, letterSpacing: '0.01em' },
          {
            x: 22,
            letterSpacing: '-0.035em',
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-overview',
              start: 'top 80px',
              end: 'bottom top',
              scrub: 0.6,
            },
          },
        );

        // 2. Agent Network — Pinned dramatic expansion + graph entrance
        const netTl = gsap.timeline({
          scrollTrigger: {
            trigger: '#sec-network',
            start: 'top 76px',
            end: '+=880',
            pin: true,
            scrub: 0.65,
            anticipatePin: 1,
          },
        });
        netTl
          .fromTo(
            '#sec-network .dx-sd-clip-box',
            { clipPath: 'inset(38% 34% 38% 34% round 18px)', scale: 1.48, x: 150, y: 80, rotate: -7 },
            { clipPath: 'inset(0% 0% 0% 0% round 12px)', scale: 1, x: 0, y: 0, rotate: 0, ease: 'none' },
            0,
          )
          .fromTo(
            '#sec-network .dx-sd-front-panel',
            { x: -64, opacity: 0.25 },
            { x: 0, opacity: 1, ease: 'none' },
            0,
          )
          .fromTo(
            '#sec-network .dx-sd-heading',
            { letterSpacing: '0.06em', y: 28 },
            { letterSpacing: '-0.02em', y: 0, ease: 'none' },
            0,
          );

        // 3. Delegation Architecture — Pinned dual overlapping image panels
        const delTl = gsap.timeline({
          scrollTrigger: {
            trigger: '#sec-delegation',
            start: 'top 76px',
            end: '+=840',
            pin: true,
            scrub: 0.65,
            anticipatePin: 1,
          },
        });
        delTl
          .fromTo(
            '#sec-delegation .dx-sd-clip-box',
            { clipPath: 'inset(10% 56% 28% 0% round 14px)', scale: 1.36, x: -90 },
            { clipPath: 'inset(0% 0% 0% 0% round 12px)', scale: 1, x: 0, ease: 'none' },
            0,
          )
          .fromTo(
            '#sec-delegation .dx-sd-secondary-inset',
            { y: 120, x: 90, scale: 0.52, rotate: 8, opacity: 0.15 },
            { y: 0, x: 0, scale: 1, rotate: -2, opacity: 1, ease: 'none' },
            0,
          )
          .fromTo(
            '#sec-delegation .dx-sd-front-panel',
            { y: 72, opacity: 0.2 },
            { y: 0, opacity: 1, ease: 'none' },
            0.05,
          );

        // 4. Cryptographic Identity — Moving horizontal mask wipe
        gsap.fromTo(
          '#sec-identity .dx-sd-clip-box',
          { clipPath: 'inset(0% 82% 0% 0% round 14px)', scale: 1.38, x: 80 },
          {
            clipPath: 'inset(0% 0% 0% 0% round 12px)',
            scale: 1,
            x: 0,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-identity',
              start: 'top 88%',
              end: 'top 20%',
              scrub: 0.65,
            },
          },
        );
        gsap.fromTo(
          '#sec-identity .dx-sd-heading',
          { x: -42, opacity: 0.3 },
          {
            x: 0,
            opacity: 1,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-identity',
              start: 'top 88%',
              end: 'top 25%',
              scrub: 0.6,
            },
          },
        );

        // 5. Policy & Authorization — Pinned illuminating list + rising visual panel
        const polTl = gsap.timeline({
          scrollTrigger: {
            trigger: '#sec-policy',
            start: 'top 76px',
            end: '+=820',
            pin: true,
            scrub: 0.65,
            anticipatePin: 1,
          },
        });
        const illumRows = gsap.utils.toArray<HTMLElement>('#sec-policy [data-scroll-highlight]');
        illumRows.forEach((row, idx) => {
          polTl.fromTo(
            row,
            { opacity: 0.18, x: -36, scale: 0.94 },
            { opacity: 1, x: 0, scale: 1, ease: 'none', duration: 0.45 },
            idx * 0.22,
          );
        });
        polTl.fromTo(
          '#sec-policy .dx-sd-clip-box',
          { clipPath: 'inset(54% 12% 0% 12% round 14px)', y: 120, scale: 1.32 },
          { clipPath: 'inset(0% 0% 0% 0% round 12px)', y: 0, scale: 1, ease: 'none', duration: 0.9 },
          0,
        );

        // 6. Human Approval — Expanding shutoff manifold from bottom-center
        gsap.fromTo(
          '#sec-approval .dx-sd-clip-box',
          { clipPath: 'inset(48% 28% 0% 28% round 16px)', scale: 1.34, y: 60 },
          {
            clipPath: 'inset(0% 0% 0% 0% round 12px)',
            scale: 1,
            y: 0,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-approval',
              start: 'top 88%',
              end: 'top 22%',
              scrub: 0.65,
            },
          },
        );

        // 7. Runtime & Execution — Layered counter-parallax
        gsap.fromTo(
          '#sec-runtime .dx-sd-clip-box',
          { clipPath: 'inset(26% 8% 26% 8% round 14px)', y: 100, scale: 1.28 },
          {
            clipPath: 'inset(0% 0% 0% 0% round 12px)',
            y: -40,
            scale: 1,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-runtime',
              start: 'top 92%',
              end: 'bottom 20%',
              scrub: 0.65,
            },
          },
        );
        gsap.fromTo(
          '#sec-runtime .dx-sd-secondary-inset',
          { y: -64, x: -36, rotate: 5, scale: 0.78 },
          {
            y: 36,
            x: 20,
            rotate: -2,
            scale: 1.04,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-runtime',
              start: 'top 92%',
              end: 'bottom 20%',
              scrub: 0.65,
            },
          },
        );

        // 8. Audit & Trust — Progressive evidence reveal
        gsap.fromTo(
          '#sec-audit .dx-sd-clip-box',
          { clipPath: 'inset(58% 0% 0% 0% round 14px)', scale: 1.28 },
          {
            clipPath: 'inset(0% 0% 0% 0% round 12px)',
            scale: 1,
            ease: 'none',
            scrollTrigger: {
              trigger: '#sec-audit',
              start: 'top 90%',
              end: 'top 26%',
              scrub: 0.65,
            },
          },
        );
      });

      // Tablet & Mobile: Smooth un-pinned scrubbed clip-path & highlight reveals
      mm.add('(max-width: 1023px) and (prefers-reduced-motion: no-preference)', () => {
        gsap.utils.toArray<HTMLElement>('.dx-sd-clip-box').forEach((el) => {
          gsap.fromTo(
            el,
            { clipPath: 'inset(28% 12% 28% 12% round 14px)', scale: 1.22 },
            {
              clipPath: 'inset(0% 0% 0% 0% round 12px)',
              scale: 1,
              ease: 'none',
              scrollTrigger: {
                trigger: el,
                start: 'top 92%',
                end: 'top 30%',
                scrub: 0.6,
              },
            },
          );
        });
        gsap.utils.toArray<HTMLElement>('[data-scroll-highlight]').forEach((row) => {
          gsap.fromTo(
            row,
            { opacity: 0.25, x: -14 },
            {
              opacity: 1,
              x: 0,
              ease: 'none',
              scrollTrigger: { trigger: row, start: 'top 86%', end: 'top 48%', scrub: 0.5 },
            },
          );
        });
      });
    }, scrollRootRef);

    ScrollTrigger.refresh();
    return () => {
      mm.revert();
      ctx.revert();
    };
  }, [authenticated, agents.length, delegations.length, decisions.length]);

  const seedDemoScenario = async () => {
    if (!activeKey || activeKey.ownerType !== 'controller') return;
    setBusy(true);
    setError(null);
    try {
      const ctrl = activeKey.ownerId;
      const existingIds = new Set(agents.map((a) => a.agent_id));
      if (!existingIds.has('org-root')) {
        await apiPost('/agents', {
          agent_id: 'org-root',
          controller: ctrl,
          display_name: 'Organisation Root Agent',
        });
      }
      if (!existingIds.has('research-agent')) {
        await apiPost('/agents', {
          agent_id: 'research-agent',
          controller: ctrl,
          display_name: 'Research Agent',
        });
      }
      const hasRootGrant = delegations.some(
        (d) => d.issuer === 'org-root' && d.subject === 'research-agent' && !d.revoked,
      );
      if (!hasRootGrant) {
        await apiPost('/delegations', {
          issuer: 'org-root',
          subject: 'research-agent',
          capabilities: ['read:docs', 'delegation:delegate'],
          ttl_seconds: 3600,
        });
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo seed failed');
    } finally {
      setBusy(false);
    }
  };

  const handleApprovalAction = async (approvalId: string, action: 'approve' | 'reject') => {
    setBusy(true);
    setError(null);
    try {
      await apiPost(`/approvals/${approvalId}/${action}`, {
        reason: action === 'approve' ? 'Approved from Security Overview' : 'Rejected from Security Overview',
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} request`);
    } finally {
      setBusy(false);
    }
  };

  const nowMs = Date.now();
  const activeDelegations = delegations.filter((d) => !d.revoked && d.expires_at * 1000 > nowMs);
  const revokedDelegationsCount = delegations.filter((d) => d.revoked).length;
  const allowCount = decisions.filter((d) => d.decision === 'ALLOW').length;
  const denyCount = decisions.filter((d) => d.decision === 'DENY').length;
  const reviewCount = decisions.filter((d) => d.decision === 'REQUIRE_APPROVAL').length;
  const runtimeAudit = audit.filter((a) => a.event.startsWith('runtime.') || a.event.includes('execution'));

  return (
    <AppShell
      title="Security Overview"
      subtitle="Scroll-driven cryptographic delegation, policy evaluation, approvals, and ledger telemetry."
    >
      {!authenticated ? (
        <div className="dx-card dx-auth-gate">
          <ShieldAlert size={22} aria-hidden="true" color="#A69A77" />
          <div>
            <h2>Authentication Required</h2>
            <p>
              All DELEGATE-X workspace endpoints enforce per-request Ed25519 proof-of-possession.
              Enroll or sign in with a controller key to view live analytics.
            </p>
            <div className="dx-row-actions">
              <Link to="/app/auth?mode=signin" className="dx-btn dx-btn-primary">
                Sign In with Existing Key
              </Link>
              <Link to="/app/auth?mode=signup" className="dx-btn dx-btn-secondary">
                Enroll Controller Key
              </Link>
            </div>
          </div>
        </div>
      ) : (
        <div ref={scrollRootRef} className="dx-scroll-dash">
          {error ? <div className="dx-alert dx-alert-err" role="alert">{error}</div> : null}

          <div className="dx-toolbar">
            <div className="dx-chip-row">
              <StatusBadge status={healthOk ? 'ACTIVE' : 'FAILED'} label={healthOk ? 'API ONLINE' : 'API OFFLINE'} />
              <span className="dx-muted-pill">Blockchain: {chainStatus}</span>
            </div>
            <div className="dx-row-actions">
              <button type="button" className="dx-btn dx-btn-secondary" onClick={load} disabled={busy}>
                <RefreshCw size={14} aria-hidden="true" /> Refresh
              </button>
              {activeKey?.ownerType === 'controller' ? (
                <button type="button" className="dx-btn dx-btn-primary" onClick={seedDemoScenario} disabled={busy}>
                  Seed Demo Agents (Idempotent)
                </button>
              ) : null}
            </div>
          </div>

          {/* SECTION 1 — Security Overview (Oversized Typography + Overlapping Visual + Live KPIs) */}
          <section id="sec-overview" className="dx-sd-section dx-sd-hero">
            <div className="dx-sd-hero-grid">
              <div className="dx-sd-hero-copy">
                <span className="dx-causal-mono-tag">01 · SECURITY OVERVIEW · {activeKey?.ownerId || 'CONTROLLER'}</span>
                <h2 className="dx-sd-display" data-scroll-type>
                  <span>CRYPTOGRAPHIC</span>
                  <span className="italic">CONTROL PLANE.</span>
                </h2>
                <p className="dx-sd-lead">
                  Real-time delegation topology, deterministic policy decisions, human approval gates,
                  and sandboxed runtime evidence bound to your controller identity.
                </p>
              </div>
              <div className="dx-sd-overlap-frame" data-scroll-parallax="36">
                <div className="dx-sd-clip-box" data-scroll-clip>
                  <SafeImage
                    src="/casaul/counterfactual-sim.jpg"
                    alt="DELEGATE-X control plane topology wall"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
                <span className="dx-sd-float-tag">
                  CONTROLLER: {activeKey?.ownerId} · ED25519 POP
                </span>
              </div>
            </div>

            <div className="dx-stat-grid" aria-label="Control plane KPIs">
              <div className="dx-stat-card">
                <div className="dx-kpi-body">
                  <small>Registered Agents</small>
                  <strong>{agents.length}</strong>
                  <span className="dx-kpi-meta">{agents.length > 0 ? 'Identity Bound' : 'No Agents'}</span>
                </div>
                <span className="dx-kpi-icon" aria-hidden="true"><Bot size={18} /></span>
              </div>

              <div className="dx-stat-card">
                <div className="dx-kpi-body">
                  <small>Active Delegations</small>
                  <strong>{activeDelegations.length}</strong>
                  <span className="dx-kpi-meta">{revokedDelegationsCount} revoked · {delegations.length} total</span>
                </div>
                <span className="dx-kpi-icon" aria-hidden="true"><GitBranch size={18} /></span>
              </div>

              <div className="dx-stat-card">
                <div className="dx-kpi-body">
                  <small>Pending Approvals</small>
                  <strong>{pendingApprovals.length}</strong>
                  <span className="dx-kpi-meta">{pendingApprovals.length > 0 ? 'Human Review Needed' : 'Queue Clear'}</span>
                </div>
                <span className="dx-kpi-icon" aria-hidden="true"><CheckSquare size={18} /></span>
              </div>

              <div className="dx-stat-card">
                <div className="dx-kpi-body">
                  <small>Authorization Decisions</small>
                  <strong>{decisions.length}</strong>
                  <span className="dx-kpi-meta">{allowCount} allow · {denyCount} deny</span>
                </div>
                <span className="dx-kpi-icon" aria-hidden="true"><Scale size={18} /></span>
              </div>
            </div>
          </section>

          {/* SECTION 2 — Agent Network (Clip-path Reveal + Live SVG Network Graph) */}
          <section id="sec-network" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">02 · AGENT NETWORK TOPOLOGY</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  AGENT <em>GRAPH</em>
                </h2>
              </div>
              <Link to="/app/agents" className="dx-link">Manage Agents →</Link>
            </div>
            <div className="dx-sd-split-overlap">
              <div className="dx-card dx-sd-front-panel" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Live Controller-to-Agent Graph</h2>
                    <p>Parent-child bindings, capability edges, and revocation state.</p>
                  </div>
                </div>
                <AgentNetworkGraph
                  controllerId={activeKey?.ownerId || 'controller'}
                  agents={agents}
                  delegations={delegations}
                />
              </div>
              <div className="dx-sd-back-media" data-scroll-parallax="48">
                <div className="dx-sd-clip-box" data-scroll-clip>
                  <SafeImage
                    src="/casaul/graph-explorer.jpg"
                    alt="Distributed agent network interconnects"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
              </div>
            </div>
          </section>

          {/* SECTION 3 — Delegation Architecture (Staggered Reveal + Parent-Child Chain) */}
          <section id="sec-delegation" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">03 · DELEGATION ARCHITECTURE</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  ATTENUATED <em>CHAINS</em>
                </h2>
              </div>
              <Link to="/app/delegations" className="dx-link">All Delegations →</Link>
            </div>
            <div className="dx-sd-split-reverse">
              <div className="dx-sd-back-media" data-scroll-parallax="40">
                <div className="dx-sd-clip-box" data-scroll-clip>
                  <SafeImage
                    src="/casaul/graph-explorer.jpg"
                    alt="Delegation hierarchy racks"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media pos-low"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
                <div className="dx-sd-secondary-inset" aria-hidden="true">
                  <SafeImage
                    src="/casaul/counterfactual-sim.jpg"
                    alt=""
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                </div>
              </div>
              <div className="dx-card dx-sd-front-panel" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Active &amp; Historical Grants</h2>
                    <p>Capability subset narrowing, monotonic TTLs, and cascade revocation.</p>
                  </div>
                </div>
                {delegations.length === 0 ? (
                  <p className="dx-empty-inline">No delegations issued yet.</p>
                ) : (
                  <div className="dx-list">
                    {delegations.slice(-5).reverse().map((d) => {
                      const status = d.revoked
                        ? 'REVOKED'
                        : d.expires_at * 1000 <= nowMs
                          ? 'EXPIRED'
                          : 'ACTIVE';
                      return (
                        <div key={d.delegation_id} className="dx-list-row">
                          <div>
                            <strong>{d.issuer} → {d.subject}</strong>
                            <small>
                              {d.capabilities.join(', ')} · Exp {new Date(d.expires_at * 1000).toLocaleString()}
                            </small>
                          </div>
                          <StatusBadge status={status} />
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* SECTION 4 — Cryptographic Identity */}
          <section id="sec-identity" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">04 · CRYPTOGRAPHIC IDENTITY</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  ED25519 <em>CUSTODY</em>
                </h2>
              </div>
              <Link to="/app/auth" className="dx-link">Identity &amp; Keys →</Link>
            </div>
            <div className="dx-sd-split-overlap">
              <div className="dx-card dx-sd-front-panel" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Active Signer &amp; Browser Custody</h2>
                    <p>Private keys stay non-extractable inside WebCrypto IndexedDB.</p>
                  </div>
                  <KeyRound size={18} color="#A69A77" aria-hidden="true" />
                </div>
                <dl className="dx-kv-list">
                  <div>
                    <dt>Active Identity</dt>
                    <dd>{activeKey ? `${activeKey.ownerType}:${activeKey.ownerId}` : 'None'}</dd>
                  </div>
                  <div>
                    <dt>Active Key ID</dt>
                    <dd className="dx-mono">{activeKey ? activeKey.keyId : 'None'}</dd>
                  </div>
                  <div>
                    <dt>Enrolled Local Keys</dt>
                    <dd>{storedKeys.length}</dd>
                  </div>
                  <div>
                    <dt>Key Storage</dt>
                    <dd>{persistenceMode} (non-extractable CryptoKey)</dd>
                  </div>
                </dl>
              </div>
              <div className="dx-sd-back-media" data-scroll-parallax="36">
                <div className="dx-sd-clip-box" data-scroll-clip>
                  <SafeImage
                    src="/casaul/evidence-audit.jpg"
                    alt="Cryptographic signal verification hardware"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
              </div>
            </div>
          </section>

          {/* SECTION 5 — Policy & Authorization (Studio Namma Scroll-Illuminated List + Live Evaluations) */}
          <section id="sec-policy" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">05 · POLICY &amp; AUTHORIZATION</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  POLICY <em>DECISIONS</em>
                </h2>
              </div>
              <Link to="/app/policy" className="dx-link">Open Policy Engine →</Link>
            </div>

            <div className="dx-sd-policy-stage">
              <div className="dx-sd-illuminated-list">
                <div className="dx-sd-illum-row" data-scroll-highlight>
                  <span>ALLOW</span>
                  <strong>{allowCount}</strong>
                </div>
                <div className="dx-sd-illum-row deny" data-scroll-highlight>
                  <span>DENY</span>
                  <strong>{denyCount}</strong>
                </div>
                <div className="dx-sd-illum-row review" data-scroll-highlight>
                  <span>REQUIRE_APPROVAL</span>
                  <strong>{reviewCount}</strong>
                </div>
                <div className="dx-sd-clip-box" data-scroll-clip style={{ marginTop: 8 }}>
                  <SafeImage
                    src="/casaul/safety-recommendations.jpg"
                    alt="Policy enforcement valve manifold"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
              </div>

              <div className="dx-card" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Recent Policy Evaluations</h2>
                    <p>Deterministic engine outcomes from backend storage.</p>
                  </div>
                </div>
                {decisions.length === 0 ? (
                  <p className="dx-empty-inline">No policy evaluations recorded yet.</p>
                ) : (
                  <div className="dx-list">
                    {decisions.slice(-5).reverse().map((ev) => (
                      <div key={ev.evaluation_id} className="dx-list-row">
                        <div>
                          <strong>{ev.agent_id} · {ev.capability}</strong>
                          <small>{ev.action} on {ev.resource} · {new Date(ev.evaluated_at).toLocaleTimeString()}</small>
                        </div>
                        <StatusBadge status={ev.decision} />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* SECTION 6 — Human Approval */}
          <section id="sec-approval" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">06 · HUMAN-IN-THE-LOOP APPROVAL</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  APPROVAL <em>QUEUE</em>
                </h2>
              </div>
              <Link to="/app/approvals" className="dx-link">Open Queue →</Link>
            </div>
            <div className="dx-sd-split-reverse">
              <div className="dx-sd-back-media" data-scroll-parallax="38">
                <div className="dx-sd-clip-box" data-scroll-clip>
                  <SafeImage
                    src="/casaul/safety-recommendations.jpg"
                    alt="Emergency shutoff and human approval manifold"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
              </div>
              <div className="dx-card dx-sd-front-panel" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Pending Operator Decisions</h2>
                    <p>Single-use approvals bound to exact SHA-256 parameter hashes.</p>
                  </div>
                </div>
                {pendingApprovals.length === 0 ? (
                  <p className="dx-empty-inline">No pending human approvals.</p>
                ) : (
                  <div className="dx-list">
                    {pendingApprovals.slice(0, 5).map((req) => (
                      <div key={req.approval_id} className="dx-list-row">
                        <div>
                          <strong>{req.agent_id} · {req.action}</strong>
                          <small>{req.capability} on {req.resource}</small>
                        </div>
                        <div className="dx-row-actions">
                          <button
                            type="button"
                            className="dx-btn dx-btn-primary"
                            disabled={busy}
                            onClick={() => handleApprovalAction(req.approval_id, 'approve')}
                          >
                            <Check size={13} aria-hidden="true" /> Approve
                          </button>
                          <button
                            type="button"
                            className="dx-btn dx-btn-danger"
                            disabled={busy}
                            onClick={() => handleApprovalAction(req.approval_id, 'reject')}
                          >
                            <X size={13} aria-hidden="true" /> Reject
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* SECTION 7 — Runtime & Execution */}
          <section id="sec-runtime" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">07 · RUNTIME &amp; EXECUTION</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  ISOLATED <em>RUNTIME</em>
                </h2>
              </div>
              <Link to="/app/runtime" className="dx-link">Runtime &amp; Tools →</Link>
            </div>
            <div className="dx-sd-split-overlap">
              <div className="dx-card dx-sd-front-panel" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Registered Tools &amp; Execution Trail</h2>
                    <p>{tools.length} registered tool{tools.length === 1 ? '' : 's'} · stripped-env python -I sandbox.</p>
                  </div>
                  <Cpu size={18} color="#A69A77" aria-hidden="true" />
                </div>
                {runtimeAudit.length === 0 ? (
                  <p className="dx-empty-inline">
                    {tools.length > 0
                      ? `${tools.length} tool(s) registered · no runtime runs recorded yet.`
                      : 'No runtime executions recorded yet.'}
                  </p>
                ) : (
                  <div className="dx-list">
                    {runtimeAudit.slice(0, 5).map((ev, idx) => (
                      <div key={`${ev.event}-${idx}`} className="dx-list-row">
                        <div>
                          <strong className="dx-mono">{ev.event}</strong>
                          <small>{ev.timestamp || (ev.at ? new Date(ev.at * 1000).toLocaleString() : '')}</small>
                        </div>
                        <Activity size={14} color="#697C68" aria-hidden="true" />
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div className="dx-sd-back-media" data-scroll-parallax="34">
                <div className="dx-sd-clip-box" data-scroll-clip>
                  <SafeImage
                    src="/casaul/counterfactual-sim.jpg"
                    alt="Isolated runtime infrastructure"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media pos-low"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
                <div className="dx-sd-secondary-inset" aria-hidden="true">
                  <SafeImage
                    src="/casaul/evidence-audit.jpg"
                    alt=""
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                </div>
              </div>
            </div>
          </section>

          {/* SECTION 8 — Audit & Trust */}
          <section id="sec-audit" className="dx-sd-section">
            <div className="dx-sd-section-head">
              <div>
                <span className="dx-causal-mono-tag">08 · AUDIT &amp; TRUST BOUNDARIES</span>
                <h2 className="dx-sd-heading" data-scroll-type>
                  IMMUTABLE <em>LEDGER</em>
                </h2>
              </div>
              <Link to="/app/audit" className="dx-link">Full Audit Log →</Link>
            </div>
            <div className="dx-grid-2">
              <div className="dx-card" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Audit Timeline</h2>
                    <p>Recent backend security events.</p>
                  </div>
                  <Terminal size={16} color="#A69A77" aria-hidden="true" />
                </div>
                {audit.length === 0 ? (
                  <p className="dx-empty-inline">No audit events yet.</p>
                ) : (
                  <div className="dx-list">
                    {audit.slice(0, 5).map((a, idx) => (
                      <div key={`${a.event}-${idx}`} className="dx-list-row">
                        <div>
                          <strong className="dx-mono">{a.event}</strong>
                          <small>{a.timestamp || (a.at ? new Date(a.at * 1000).toLocaleString() : '')}</small>
                        </div>
                        <Activity size={14} color="#697C68" aria-hidden="true" />
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="dx-card" data-scroll-stagger>
                <div className="dx-card-head">
                  <div>
                    <h2>Blockchain &amp; Security Boundaries</h2>
                    <p>Honest operational disclosure.</p>
                  </div>
                  <Link2 size={16} color="#A69A77" aria-hidden="true" />
                </div>
                <div className="dx-sd-clip-box" data-scroll-clip style={{ marginBottom: 14, aspectRatio: '21 / 9' }}>
                  <SafeImage
                    src="/casaul/evidence-audit.jpg"
                    alt="Immutable audit evidence signal"
                    onLoad={() => ScrollTrigger.refresh()}
                    className="dx-sd-media"
                  />
                  <div className="dx-sd-media-scrim" aria-hidden="true" />
                </div>
                {chainEvents.length === 0 ? (
                  <p className="dx-empty-inline">On-chain anchor status: {chainStatus}</p>
                ) : (
                  <div className="dx-list">
                    {chainEvents.slice(0, 4).map((ev, idx) => (
                      <div key={`${ev.tx_hash || idx}`} className="dx-list-row">
                        <div>
                          <strong>{ev.event_name || 'IndexedEvent'}</strong>
                          <small className="dx-mono">{ev.tx_hash ? `${ev.tx_hash.slice(0, 14)}…` : ''}</small>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
                <div className="dx-divider-top">
                  <p className="dx-hint">
                    Subprocess isolation (<code>python -I</code>) is not a hardware enclave or OS VM boundary.
                    On-chain anchoring requires an explicit Anvil / EVM RPC endpoint.
                  </p>
                </div>
              </div>
            </div>
          </section>
        </div>
      )}
    </AppShell>
  );
}
