import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Cpu,
  GitBranch,
  KeyRound,
  Lock,
  Menu,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { LandingFooter } from '../components/LandingFooter';
import { SafeImage } from '../components/SafeImage';

const SHOWREEL_DESKTOP = '/media/delegatex-showreel.mp4';
const SHOWREEL_MOBILE = '/media/delegatex-showreel-mobile.mp4';
const SHOWREEL_POSTER = '/media/delegatex-showreel-poster.png';

function GpHoverText({ label }: { label: string }) {
  return (
    <span className="dx-gp-link">
      <span className="dx-gp-link-first">{label}</span>
      <span className="dx-gp-link-second" aria-hidden="true">{label}</span>
    </span>
  );
}

const CAPABILITY_PILLARS = [
  {
    num: '02 · VERIFIABLE AGENT IDENTITY',
    title: 'Non-extractable Ed25519 keys in browser custody.',
    icon: Lock,
    body: 'Controllers and agents authenticate every HTTP call with X-DELEGATE-* Ed25519 proof-of-possession signatures, canonical payloads, timestamps, and single-use nonces. Private keys stay inside IndexedDB CryptoKey custody.',
  },
  {
    num: '03 · DELEGATION ARCHITECTURE',
    title: 'Explicit root-to-leaf authority chains.',
    icon: GitBranch,
    body: 'Every delegated action traces back to a verifiable controller root. Parent-child links record issuer, subject, allowed capabilities, and expiry timestamps.',
  },
  {
    num: '04 · CAPABILITY ATTENUATION',
    title: 'Strict subset narrowing at every hop.',
    icon: ShieldCheck,
    body: 'Sub-agents can never escalate privileges beyond their parent delegation. Capability sets and TTLs attenuate monotonically down the tree.',
  },
  {
    num: '05 · CRYPTOGRAPHIC VERIFICATION',
    title: 'Per-request proof-of-possession.',
    icon: KeyRound,
    body: 'Zero bearer tokens in localStorage or sessionStorage. Every API request is individually signed and verified against active public key records.',
  },
  {
    num: '06 · CASCADE REVOCATION',
    title: 'Revoke an ancestor. Invalidate every descendant.',
    icon: ShieldAlert,
    body: 'Revoking a parent delegation or rotating/revoking a signing key immediately invalidates all downstream delegated branches.',
  },
  {
    num: '07 · DETERMINISTIC POLICY ENGINE',
    title: 'Deny-by-default rules. Reproducible outcomes.',
    icon: Scale,
    body: 'Versioned policies evaluate agent, capability, resource, and action deterministically into ALLOW, DENY, or REQUIRE_APPROVAL with reason codes.',
  },
];

export function LandingPage() {
  const [navOpen, setNavOpen] = useState(false);
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 768 : false,
  );

  useEffect(() => {
    const onResize = () => setIsMobile(window.innerWidth <= 768);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return undefined;
    const nodes = document.querySelectorAll('[data-reveal]');
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            observer.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.08 },
    );
    nodes.forEach((n) => observer.observe(n));
    return () => observer.disconnect();
  }, []);

  return (
    <div className="dx-causal-site">
      <div className="dx-causal-grain" aria-hidden="true" />

      {/* Header */}
      <header className="dx-causal-nav">
        <div className="dx-causal-nav-inner">
          <Link to="/home" className="dx-causal-brand">
            <span className="dx-causal-brand-mark" aria-hidden="true">
              <ShieldCheck size={15} />
            </span>
            <span>DELEGATE-X</span>
          </Link>

          <nav className={`dx-causal-links ${navOpen ? 'open' : ''}`} aria-label="Public navigation">
            <a href="#problem" onClick={() => setNavOpen(false)}>
              <GpHoverText label="Product" />
            </a>
            <a href="#delegation" onClick={() => setNavOpen(false)}>
              <GpHoverText label="Delegation" />
            </a>
            <a href="#showreel" onClick={() => setNavOpen(false)}>
              <GpHoverText label="Architecture" />
            </a>
            <a href="#boundaries" onClick={() => setNavOpen(false)}>
              <GpHoverText label="Trust Boundaries" />
            </a>
            <div className="dx-causal-nav-actions">
              <Link to="/app/auth?mode=signin" className="dx-causal-btn-ghost" onClick={() => setNavOpen(false)}>
                Sign In
              </Link>
              <Link to="/app/auth?mode=signup" className="dx-causal-btn-ghost" onClick={() => setNavOpen(false)}>
                Enroll Key
              </Link>
              <Link to="/app" className="dx-causal-btn-olive" onClick={() => setNavOpen(false)}>
                <span>Open Control Plane</span>
                <ArrowUpRight size={14} aria-hidden="true" />
              </Link>
            </div>
          </nav>

          <button
            type="button"
            className="dx-icon-btn dx-mobile-only"
            onClick={() => setNavOpen((v) => !v)}
            aria-label={navOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={navOpen}
          >
            {navOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
        </div>
      </header>

      {/* Hero */}
      <section id="editorial-statement" className="dx-causal-hero dx-causal-has-bg">
        <SafeImage
          src="/casaul/counterfactual-sim.jpg"
          alt=""
          aria-hidden="true"
          className="dx-causal-bg-img pos-hero"
        />
        <div className="dx-causal-bg-scrim hero" aria-hidden="true" />
        <div className="dx-causal-container">
          <p className="dx-causal-mono-kicker">
            CRYPTOGRAPHIC RUNTIME AUTHORIZATION · DELEGATED AI INFRASTRUCTURE
          </p>
          <h1 className="dx-causal-hero-title">
            <span>DELEGATION WITHOUT</span>
            <span className="dx-causal-serif-italic">BLIND TRUST.</span>
          </h1>
          <div className="dx-causal-hero-subrow">
            <p className="dx-causal-hero-desc">
              Verifiable identity and runtime authorization for AI agent delegation.
            </p>
            <div className="dx-causal-hero-ctas">
              <Link to="/app" className="dx-causal-btn-olive">
                <span>Open Control Plane</span>
                <ArrowUpRight size={15} aria-hidden="true" />
              </Link>
              <Link to="/app/auth?mode=signup" className="dx-causal-btn-outline">
                <KeyRound size={14} aria-hidden="true" />
                <span>Enroll Controller Key</span>
              </Link>
              <Link to="/app/auth?mode=signin" className="dx-causal-btn-outline">
                <span>Sign In</span>
              </Link>
            </div>
          </div>

          {/* Atmospheric Architectural Centerpiece */}
          <div className="dx-causal-centerpiece" data-reveal>
            <div className="dx-causal-center-head">
              <span className="dx-causal-mono-tag">AUTHORIZATION PIPELINE · ZERO BEARER TOKENS</span>
              <span className="dx-causal-mono-tag muted">ED25519 POP · ATTENUATION · PYTHON -I</span>
            </div>
            <div className="dx-causal-pipeline-grid">
              <div className="dx-causal-pipe-node">
                <small>01 / IDENTITY</small>
                <strong>Controller &amp; Agent Keys</strong>
                <span>IndexedDB non-extractable Ed25519</span>
              </div>
              <div className="dx-causal-pipe-arrow" aria-hidden="true">
                <ArrowRight size={16} />
              </div>
              <div className="dx-causal-pipe-node">
                <small>02 / DELEGATION</small>
                <strong>Attenuated Chain</strong>
                <span>Strict capability subset &amp; TTL</span>
              </div>
              <div className="dx-causal-pipe-arrow" aria-hidden="true">
                <ArrowRight size={16} />
              </div>
              <div className="dx-causal-pipe-node">
                <small>03 / POLICY &amp; HITL</small>
                <strong>Deterministic Gate</strong>
                <span>ALLOW · DENY · REQUIRE_APPROVAL</span>
              </div>
              <div className="dx-causal-pipe-arrow" aria-hidden="true">
                <ArrowRight size={16} />
              </div>
              <div className="dx-causal-pipe-node">
                <small>04 / EXECUTION</small>
                <strong>Isolated Runtime</strong>
                <span>Registered tools &amp; audit hash</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 01 · The Authorization Problem */}
      <section id="problem" className="dx-causal-section">
        <div className="dx-causal-container dx-causal-asymmetric" data-reveal>
          <div>
            <span className="dx-causal-mono-tag">01 · THE AUTHORIZATION PROBLEM</span>
            <h2 className="dx-causal-section-heading">
              Agents should propose.<br />
              <em>Policy must decide.</em>
            </h2>
            <div className="dx-causal-prose" style={{ marginTop: 24 }}>
              <p>
                Traditional agent frameworks hand long-lived bearer tokens directly to LLM tool loops.
                Once delegated, authority cannot be cleanly narrowed, inspected, or revoked across
                sub-agents.
              </p>
              <p>
                DELEGATE-X separates intent from authority: every request is signed by a hardware- or
                browser-bound Ed25519 key, checked against an attenuated delegation chain, evaluated by
                a versioned policy engine, and logged with tamper-evident execution hashes.
              </p>
            </div>
          </div>
          <div className="dx-causal-feature-photo">
            <SafeImage
              src="/casaul/evidence-audit.jpg"
              alt="Hardware signal verification and deterministic authorization boundary"
              className="dx-causal-photo-img"
            />
            <div className="dx-causal-photo-caption">
              <span className="dx-causal-mono-tag">SIGNAL &amp; POLICY VERIFICATION</span>
              <small>Every agent invocation is verified before tool execution.</small>
            </div>
          </div>
        </div>
      </section>

      {/* 02–07 · Core Architecture Grid */}
      <section id="delegation" className="dx-causal-section dx-causal-band-alt dx-causal-has-bg">
        <SafeImage
          src="/casaul/graph-explorer.jpg"
          alt=""
          aria-hidden="true"
          className="dx-causal-bg-img pos-mid"
        />
        <div className="dx-causal-bg-scrim strong" aria-hidden="true" />
        <div className="dx-causal-container">
          <div className="dx-causal-band-head" data-reveal>
            <span className="dx-causal-mono-tag">02 – 07 · INFRASTRUCTURE GUARANTEES</span>
            <h2 className="dx-causal-section-heading">
              Cryptographic boundaries<br />
              <em>at every hop.</em>
            </h2>
          </div>
          <div className="dx-causal-card-grid">
            {CAPABILITY_PILLARS.map((item) => {
              const Icon = item.icon;
              return (
                <article key={item.num} className="dx-causal-card" data-reveal>
                  <div className="dx-causal-card-top">
                    <span className="dx-causal-mono-tag">{item.num}</span>
                    <Icon size={16} color="#A69A77" aria-hidden="true" />
                  </div>
                  <h3>{item.title}</h3>
                  <p>{item.body}</p>
                </article>
              );
            })}
          </div>
        </div>
      </section>

      {/* 08 · Human-in-the-Loop & Isolated Runtime */}
      <section className="dx-causal-section">
        <div className="dx-causal-container dx-causal-two-col" data-reveal>
          <article className="dx-causal-panel dx-causal-panel-bg">
            <SafeImage
              src="/casaul/safety-recommendations.jpg"
              alt=""
              aria-hidden="true"
              className="dx-causal-panel-img"
            />
            <div className="dx-causal-panel-scrim" aria-hidden="true" />
            <div className="dx-causal-panel-content">
              <span className="dx-causal-mono-tag">08 · HUMAN-IN-THE-LOOP APPROVAL</span>
              <h3>Single-use approval bound to exact parameter hashes.</h3>
              <p>
                High-risk tool invocations transition to WAITING_APPROVAL and bind an operator approval
                to the canonical SHA-256 parameters hash. Approvals are single-use, expiring, and
                cannot be replayed for mutated arguments.
              </p>
            </div>
          </article>
          <article className="dx-causal-panel dx-causal-panel-bg">
            <SafeImage
              src="/casaul/evidence-audit.jpg"
              alt=""
              aria-hidden="true"
              className="dx-causal-panel-img"
            />
            <div className="dx-causal-panel-scrim" aria-hidden="true" />
            <div className="dx-causal-panel-content">
              <div className="dx-causal-card-top">
                <span className="dx-causal-mono-tag">08B · ISOLATED RUNTIME</span>
                <Cpu size={16} color="#A69A77" aria-hidden="true" />
              </div>
              <h3>Sandboxed execution with stripped environment.</h3>
              <p>
                Only explicitly registered tools execute inside isolated subprocesses (python -I) with
                enforced timeouts, sanitized output hashes, and immutable execution evidence stored in
                PostgreSQL.
              </p>
            </div>
          </article>
        </div>
      </section>

      {/* Protocol Showreel (Preserved 17.98s Film) */}
      <section id="showreel" className="dx-causal-section dx-causal-band-alt dx-causal-has-bg">
        <SafeImage
          src="/casaul/evidence-audit.jpg"
          alt=""
          aria-hidden="true"
          className="dx-causal-bg-img pos-mid"
        />
        <div className="dx-causal-bg-scrim strong" aria-hidden="true" />
        <div className="dx-causal-container">
          <div className="dx-causal-band-head" data-reveal>
            <span className="dx-causal-mono-tag">PROTOCOL SHOWREEL · 18S ARCHITECTURAL WALKTHROUGH</span>
            <h2 className="dx-causal-section-heading">
              Six stages from root identity<br />
              <em>to cascade revocation.</em>
            </h2>
          </div>
          <div className="dx-causal-showreel-frame" data-reveal>
            <video
              className="dx-showreel-player"
              src={isMobile ? SHOWREEL_MOBILE : SHOWREEL_DESKTOP}
              poster={SHOWREEL_POSTER}
              controls
              autoPlay
              loop
              muted
              playsInline
              preload="auto"
              aria-label="DELEGATE-X protocol architecture showreel"
            />
          </div>
        </div>
      </section>

      {/* 09 · Architecture and Trust Boundaries */}
      <section id="boundaries" className="dx-causal-section dx-causal-has-bg">
        <SafeImage
          src="/casaul/safety-recommendations.jpg"
          alt=""
          aria-hidden="true"
          className="dx-causal-bg-img pos-mid"
        />
        <div className="dx-causal-bg-scrim strong" aria-hidden="true" />
        <div className="dx-causal-container">
          <div className="dx-causal-band-head" data-reveal>
            <span className="dx-causal-mono-tag">09 · ARCHITECTURE AND TRUST BOUNDARIES</span>
            <h2 className="dx-causal-section-heading">
              Documented Security Boundaries.<br />
              <em>Honest operational scope.</em>
            </h2>
          </div>
          <div className="dx-causal-two-col" data-reveal>
            <article className="dx-causal-panel">
              <div className="dx-causal-card-top">
                <span className="dx-causal-mono-tag">ENFORCED IN THIS BUILD</span>
                <CheckCircle2 size={16} color="#697C68" aria-hidden="true" />
              </div>
              <ul className="dx-causal-list">
                <li>Non-extractable Ed25519 browser keys stored in IndexedDB</li>
                <li>Per-request X-DELEGATE-* PoP signatures &amp; single-use nonces</li>
                <li>Capability attenuation, TTL monotonicity &amp; cascade revocation</li>
                <li>Deterministic deny-by-default policy engine &amp; parameter-bound HITL</li>
                <li>Stripped-environment python -I tool execution with output hashes</li>
              </ul>
            </article>
            <article className="dx-causal-panel">
              <div className="dx-causal-card-top">
                <span className="dx-causal-mono-tag">NON-CLAIMS &amp; BOUNDARIES</span>
                <Terminal size={16} color="#A69A77" aria-hidden="true" />
              </div>
              <ul className="dx-causal-list">
                <li>Blockchain anchoring requires an explicit Anvil / EVM RPC configuration</li>
                <li>If RPC is unconfigured, on-chain status reports Unavailable (503)</li>
                <li>Subprocess isolation is not a hardware enclave or OS VM boundary</li>
                <li>Controller bootstrap requires operator-minted single-use tokens</li>
              </ul>
            </article>
          </div>
        </div>
      </section>

      {/* 10 · Enter the Control Plane (Final Section — No Footer) */}
      <section className="dx-causal-cta-band dx-causal-has-bg">
        <SafeImage
          src="/casaul/counterfactual-sim.jpg"
          alt=""
          aria-hidden="true"
          className="dx-causal-bg-img pos-low"
        />
        <div className="dx-causal-bg-scrim cta" aria-hidden="true" />
        <div className="dx-causal-container dx-causal-cta-inner" data-reveal>
          <span className="dx-causal-mono-tag">10 · ENTER THE CONTROL PLANE</span>
          <h2 className="dx-causal-hero-title">
            <span>AUTHORIZE EVERY</span>
            <span className="dx-causal-serif-italic">AGENT ACTION.</span>
          </h2>
          <p className="dx-causal-hero-desc">
            Enroll a controller key, inspect live delegation trees, evaluate deterministic policies,
            and review audit trails inside the DELEGATE-X workspace.
          </p>
          <div className="dx-causal-hero-ctas">
            <Link to="/app" className="dx-causal-btn-olive">
              <span>Open Control Plane</span>
              <ArrowUpRight size={15} aria-hidden="true" />
            </Link>
            <Link to="/app/auth?mode=signup" className="dx-causal-btn-outline">
              <KeyRound size={14} aria-hidden="true" />
              <span>Enroll Controller Key</span>
            </Link>
            <Link to="/app/auth?mode=signin" className="dx-causal-btn-outline">
              <span>Sign In</span>
            </Link>
          </div>
        </div>
      </section>

      <LandingFooter />
    </div>
  );
}
