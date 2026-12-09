import { Link } from 'react-router-dom';
import { API_BASE } from '../lib/api';

const DRIFTBAR_FOOTER_VIDEO =
  'https://d2ol7oe51mr4n9.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/4d01c727-d9c5-47c8-a778-35a451ffd39f.mp4';

export function LandingFooter() {
  const apiDocsUrl = `${API_BASE}/docs`;
  const apiHealthUrl = `${API_BASE}/health`;

  return (
    <footer className="driftbar-footer" id="platform-footer">
      {/* Layer 0: Original Driftbar Reference Video */}
      <video
        src={DRIFTBAR_FOOTER_VIDEO}
        autoPlay
        muted
        loop
        playsInline
        preload="auto"
        className="driftbar-video-bg"
        aria-hidden="true"
      />

      {/* Layer 1: Oversized Frosted-Glass DELEGATE-X Wordmark */}
      <div aria-hidden="true" className="driftbar-wordmark">
        DELEGATE-X
      </div>

      {/* Layer 2: Atmospheric Fade & Bottom Fog */}
      <div aria-hidden="true" className="driftbar-atmospheric-fade" />
      <div aria-hidden="true" className="driftbar-bottom-fog" />

      {/* Layer 3: Driftbar Master Content Grid */}
      <div className="driftbar-content-grid">
        {/* Brand Column (440u) */}
        <div className="driftbar-brand-col">
          <div className="driftbar-brand-head">
            <div className="driftbar-brand-icon" aria-hidden="true">
              <span className="driftbar-brand-dot" />
            </div>
            <span className="driftbar-brand-name">DELEGATE-X</span>
          </div>

          <p className="driftbar-brand-desc">
            Verifiable identity and cryptographic runtime authorization for AI agent delegation.
            Enforce attenuated capability boundaries before any tool executes.
          </p>

          <div className="driftbar-brand-actions">
            <Link to="/app" id="footer-brand-enter-btn" className="driftbar-launch-btn">
              <span>Open Control Plane</span>
              <svg width="12" height="12" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5} aria-hidden="true">
                <path strokeLinecap="round" strokeLinejoin="round" d="M13 7l5 5m0 0l-5 5m5-5H6" />
              </svg>
            </Link>
            <div className="driftbar-status-pill">
              <span className="driftbar-status-dot" aria-hidden="true" />
              <span>Ed25519 PoP · Zero Bearer Tokens</span>
            </div>
          </div>

          <div className="driftbar-legal">
            <p>© 2026 DELEGATE-X. Built for Verifiable Agent Authorization.</p>
            <p className="driftbar-legal-sub">
              Non-extractable IndexedDB keys · Deterministic policy &amp; isolated runtime
            </p>
          </div>
        </div>

        {/* Column 2: Platform Modules (240u) */}
        <div className="driftbar-col">
          <span className="driftbar-col-heading">Platform Modules</span>
          <ul className="driftbar-col-list">
            <li><Link to="/app">Security Overview</Link></li>
            <li><Link to="/app/auth?mode=signup">Enroll Controller Key</Link></li>
            <li><Link to="/app/auth?mode=signin">Controller Sign In</Link></li>
            <li><Link to="/app/agents">Agent Identities</Link></li>
            <li><Link to="/app/delegations">Delegation Tree</Link></li>
            <li><Link to="/app/policy">Policy Engine</Link></li>
            <li><Link to="/app/approvals">HITL Approvals</Link></li>
            <li><Link to="/app/runtime">Runtime &amp; Tools</Link></li>
            <li><Link to="/app/audit">Audit &amp; Chain</Link></li>
          </ul>
        </div>

        {/* Column 3: Core Specifications (240u) */}
        <div className="driftbar-col">
          <span className="driftbar-col-heading">Core Specifications</span>
          <ul className="driftbar-col-list">
            <li>Ed25519 Request PoP</li>
            <li>IndexedDB Key Custody</li>
            <li>Capability Attenuation</li>
            <li>TTL Monotonicity</li>
            <li>Cascade Revocation</li>
            <li>Deny-by-Default Policy</li>
            <li>Parameter-Bound HITL</li>
            <li>python -I Tool Sandbox</li>
            <li>Tamper-Evident Audit</li>
          </ul>
        </div>

        {/* Column 4: Integration & API (1fr) */}
        <div className="driftbar-col">
          <span className="driftbar-col-heading">Integration &amp; API</span>
          <ul className="driftbar-col-list">
            <li>
              <a href={apiDocsUrl} target="_blank" rel="noopener noreferrer" className="driftbar-ext-link">
                <span>FastAPI OpenAPI Specs</span>
                <span className="driftbar-ext-arrow">↗</span>
              </a>
            </li>
            <li>
              <a href={apiHealthUrl} target="_blank" rel="noopener noreferrer" className="driftbar-ext-link">
                <span>System Health Check</span>
                <span className="driftbar-ext-arrow">↗</span>
              </a>
            </li>
            <li>
              <Link to="/intro">Replay Brand Intro</Link>
            </li>
          </ul>

          <div className="driftbar-arch-box">
            <span className="driftbar-arch-label">System Architecture</span>
            <div className="driftbar-arch-tags">
              <span>FastAPI</span>
              <span>PostgreSQL</span>
              <span>WebCrypto</span>
              <span>python -I</span>
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}

export default LandingFooter;
