import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import {
  canonicalChallengePayload,
  canonicalKeyEnrollPayload,
  deleteKeyEntry,
  listKeyEntries,
  saveKeyEntry,
  type StoredKeyEntry,
} from '../lib/crypto';
import { signedRequest } from '../lib/api';
import { Modal } from '../components/Modal';
import { SafeImage } from '../components/SafeImage';
import { StatusBadge } from '../components/StatusBadge';
import { LandingPage } from '../pages/LandingPage';

describe('Phase 13 Crypto & Key Storage', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  it('produces exact DELEGATE-X:v1 canonical payloads', () => {
    const enroll = new TextDecoder().decode(
      canonicalKeyEnrollPayload('controller', 'org-1', 'PUB_B64', 1700000000, 'n1'),
    );
    expect(enroll).toBe(
      'DELEGATE-X:v1:key-enroll:{"nonce":"n1","owner_id":"org-1","owner_type":"controller","public_key_b64":"PUB_B64","timestamp":1700000000}',
    );

    const chal = new TextDecoder().decode(
      canonicalChallengePayload('cid-1', 'n2', 'agent', 'a1', 'k1', 1700000100),
    );
    expect(chal).toBe(
      'DELEGATE-X:v1:challenge:{"challenge_id":"cid-1","expires_at":1700000100,"key_id":"k1","nonce":"n2","owner_id":"a1","owner_type":"agent"}',
    );
  });

  it('never writes keys to localStorage or sessionStorage', async () => {
    const mockEntry: StoredKeyEntry = {
      keyId: 'k-mem-1',
      ownerType: 'controller',
      ownerId: 'org-1',
      publicKeyB64: 'PUB',
      privateKey: {} as CryptoKey,
      publicKey: {} as CryptoKey,
      createdAt: 1700000000,
    };
    const mode = await saveKeyEntry(mockEntry);
    expect(['indexeddb', 'memory']).toContain(mode);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    const listed = await listKeyEntries();
    expect(listed.entries.some((e) => e.keyId === 'k-mem-1')).toBe(true);
    await deleteKeyEntry('k-mem-1');
  });
});

describe('Phase 13 UI Security States & Landing Page', () => {
  it('renders explicit ALLOW / DENY / REQUIRE_APPROVAL badges with text', () => {
    const { rerender } = render(<StatusBadge status="ALLOW" />);
    expect(screen.getByRole('status').textContent).toContain('ALLOW');

    rerender(<StatusBadge status="DENY" />);
    expect(screen.getByRole('status').textContent).toContain('DENY');

    rerender(<StatusBadge status="REQUIRE_APPROVAL" />);
    expect(screen.getByRole('status').textContent).toContain('REQUIRE_APPROVAL');
  });

  it('renders LandingPage with documented security boundaries', () => {
    vi.stubGlobal('IntersectionObserver', class {
      observe() {}
      disconnect() {}
    });
    render(
      <MemoryRouter>
        <LandingPage />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Documented Security Boundaries/i)).toBeTruthy();
    expect(screen.getAllByText(/Open Control Plane/i).length).toBeGreaterThan(0);
  });

  it('uses memory-only fallback when IndexedDB is unavailable and clears on 401', async () => {
    // jsdom has no indexedDB -> verifies memory-only fallback
    const entry: StoredKeyEntry = {
      keyId: 'k-fallback-1',
      ownerType: 'controller',
      ownerId: 'org-1',
      publicKeyB64: 'PUB',
      privateKey: {} as CryptoKey,
      publicKey: {} as CryptoKey,
      createdAt: 1700000000,
    };
    const mode = await saveKeyEntry(entry);
    expect(mode).toBe('memory');

    // Simulate 401 from backend -> onUnauthorized callback fires
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        json: async () => ({ detail: 'authentication key is not active' }),
      }),
    );
    const onUnauthorized = vi.fn();
    // Mock crypto.subtle for buildSignedHeaders in jsdom
    vi.stubGlobal('crypto', {
      getRandomValues: (arr: Uint8Array) => arr.fill(1),
      subtle: {
        digest: async () => new Uint8Array(32).buffer,
        sign: async () => new Uint8Array(64).buffer,
      },
    });

    await expect(
      signedRequest(entry, '/agents', 'GET', undefined, onUnauthorized),
    ).rejects.toThrow(/authentication key is not active/);
    expect(onUnauthorized).toHaveBeenCalledWith('authentication key is not active');
    await deleteKeyEntry('k-fallback-1');
  });

  it('Modal closes on Escape and exposes accessible dialog attributes', () => {
    const onClose = vi.fn();
    render(
      <Modal title="Confirm Revoke" onClose={onClose}>
        <p>Body</p>
      </Modal>,
    );
    const dialog = screen.getByRole('dialog');
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('SafeImage renders graceful fallback on image load error', () => {
    render(<SafeImage src="/broken.jpg" alt="Runtime preview" fallbackLabel="UNAVAILABLE" />);
    const img = screen.getByRole('img', { name: 'Runtime preview' });
    fireEvent.error(img);
    expect(screen.getByText('UNAVAILABLE')).toBeTruthy();
  });
});
