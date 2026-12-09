import React, { useEffect, useState } from 'react';
import { NavLink, Link } from 'react-router-dom';
import {
  Activity,
  ArrowLeft,
  Bot,
  CheckSquare,
  Cpu,
  GitBranch,
  KeyRound,
  LogOut,
  Menu,
  Scale,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { useAuth } from '../lib/authContext';

const NAV_GROUPS = [
  {
    heading: 'CONTROL PLANE',
    items: [
      { to: '/app', label: 'Overview', icon: Activity, end: true },
      { to: '/app/auth', label: 'Identity & Keys', icon: KeyRound, end: false },
      { to: '/app/agents', label: 'Agents', icon: Bot, end: false },
    ],
  },
  {
    heading: 'AUTHORIZATION',
    items: [
      { to: '/app/delegations', label: 'Delegations', icon: GitBranch, end: false },
      { to: '/app/policy', label: 'Policy Engine', icon: Scale, end: false },
      { to: '/app/approvals', label: 'Approvals', icon: CheckSquare, end: false },
    ],
  },
  {
    heading: 'EXECUTION & LEDGER',
    items: [
      { to: '/app/runtime', label: 'Runtime & Tools', icon: Cpu, end: false },
      { to: '/app/audit', label: 'Audit & Chain', icon: Terminal, end: false },
    ],
  },
];

export function AppShell({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  const { activeKey, authenticated, persistenceMode, authNotice, clearAuthNotice, signOut } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    if (!mobileOpen) return undefined;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileOpen]);

  return (
    <div className="dx-rivr-shell">
      <div className="dx-rivr-ambient" aria-hidden="true" />
      <div className="dx-rivr-frame">
        {mobileOpen ? (
          <div
            className="dx-sidebar-backdrop"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
        ) : null}

        <aside className={`dx-sidebar ${mobileOpen ? 'open' : ''}`} aria-label="Primary navigation">
          <div className="dx-sidebar-brand">
            <Link to="/home" className="dx-brand-link">
              <span className="dx-brand-mark">
                <ShieldCheck size={20} aria-hidden="true" />
              </span>
              <span>
                <strong>DELEGATE-X</strong>
                <small>AUTHORIZATION LAYER</small>
              </span>
            </Link>
            <button
              type="button"
              className="dx-icon-btn dx-mobile-only"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation"
            >
              <X size={18} />
            </button>
          </div>

          <nav className="dx-nav">
            {NAV_GROUPS.map((group) => (
              <div key={group.heading} className="dx-nav-group">
                <span className="dx-nav-heading">{group.heading}</span>
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.end}
                      onClick={() => setMobileOpen(false)}
                      className={({ isActive }) => `dx-nav-item ${isActive ? 'active' : ''}`}
                    >
                      <Icon size={17} aria-hidden="true" />
                      <span>{item.label}</span>
                    </NavLink>
                  );
                })}
              </div>
            ))}
          </nav>

          <div className="dx-sidebar-footer">
            <Link to="/home" className="dx-back-intro-link">
              <ArrowLeft size={14} aria-hidden="true" />
              <span>Public Website</span>
            </Link>
            <div className={`dx-pop-card ${authenticated ? 'ok' : 'warn'}`}>
              <small>REQUEST SIGNER</small>
              <strong>
                {authenticated && activeKey
                  ? `${activeKey.ownerType}:${activeKey.ownerId}`
                  : 'Unauthenticated'}
              </strong>
              <span>
                {authenticated && activeKey
                  ? `Ed25519 PoP · ${persistenceMode}`
                  : 'Enroll or activate key'}
              </span>
            </div>
          </div>
        </aside>

        <div className="dx-workspace-main">
          <header className="dx-topbar">
            <div className="dx-topbar-left">
              <button
                type="button"
                className="dx-icon-btn dx-mobile-only"
                onClick={() => setMobileOpen(true)}
                aria-label="Open navigation"
                aria-expanded={mobileOpen}
              >
                <Menu size={18} />
              </button>
              <div>
                <h1 className="dx-page-title">{title}</h1>
                <p className="dx-page-subtitle">{subtitle}</p>
              </div>
            </div>
            <div className="dx-topbar-right dx-row-actions">
              {authenticated && activeKey ? (
                <>
                  <Link to="/app/auth" className="dx-auth-pill ok">
                    <KeyRound size={14} aria-hidden="true" />
                    <span>{`${activeKey.ownerId} (${activeKey.keyId.slice(0, 8)}…)`}</span>
                  </Link>
                  <button
                    type="button"
                    className="dx-btn dx-btn-secondary"
                    onClick={signOut}
                    aria-label="Sign out"
                  >
                    <LogOut size={14} aria-hidden="true" />
                    <span>Sign Out</span>
                  </button>
                </>
              ) : (
                <>
                  <Link to="/app/auth?mode=signin" className="dx-auth-pill">
                    <span>Sign In</span>
                  </Link>
                  <Link to="/app/auth?mode=signup" className="dx-btn dx-btn-primary">
                    <KeyRound size={14} aria-hidden="true" />
                    <span>Enroll Key</span>
                  </Link>
                </>
              )}
            </div>
          </header>

          {authNotice ? (
            <div className="dx-alert dx-alert-warn" role="alert">
              <span>{authNotice}</span>
              <button type="button" onClick={clearAuthNotice} aria-label="Dismiss notice">
                <X size={15} />
              </button>
            </div>
          ) : null}

          <main className="dx-content">{children}</main>
        </div>
      </div>
    </div>
  );
}
