import { AlertTriangle, CheckCircle2, Clock, ShieldAlert, XCircle } from 'lucide-react';

type Tone = 'allow' | 'deny' | 'warn' | 'muted' | 'info';

const TONE_MAP: Record<string, Tone> = {
  ALLOW: 'allow',
  APPROVED: 'allow',
  SUCCEEDED: 'allow',
  ACTIVE: 'allow',
  CONFIRMED: 'allow',
  DENY: 'deny',
  REJECTED: 'deny',
  REVOKED: 'deny',
  FAILED: 'deny',
  REQUIRE_APPROVAL: 'warn',
  WAITING_APPROVAL: 'warn',
  PENDING: 'warn',
  EXPIRED: 'warn',
  ROTATED: 'muted',
  CANCELLED: 'muted',
  AUTHORIZED: 'info',
  RUNNING: 'info',
  PROPOSED: 'info',
};

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const upper = status.toUpperCase();
  const tone = TONE_MAP[upper] || 'muted';
  const text = label || upper;

  return (
    <span className={`dx-badge dx-badge-${tone}`} role="status">
      {tone === 'allow' && <CheckCircle2 size={13} aria-hidden="true" />}
      {tone === 'deny' && <XCircle size={13} aria-hidden="true" />}
      {tone === 'warn' && <AlertTriangle size={13} aria-hidden="true" />}
      {tone === 'info' && <Clock size={13} aria-hidden="true" />}
      {tone === 'muted' && <ShieldAlert size={13} aria-hidden="true" />}
      <span>{text}</span>
    </span>
  );
}
