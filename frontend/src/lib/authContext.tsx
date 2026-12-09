import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { publicRequest, signedRequest } from './api';
import {
  canonicalChallengePayload,
  canonicalKeyEnrollPayload,
  deleteKeyEntry,
  generateNonExtractableEd25519Keypair,
  isWebCryptoEd25519Supported,
  listKeyEntries,
  randomNonce,
  saveKeyEntry,
  signPayload,
  type OwnerType,
  type PersistenceMode,
  type StoredKeyEntry,
} from './crypto';
import type { PublicKeyRecord } from './api';

type AuthContextValue = {
  activeKey: StoredKeyEntry | null;
  enrolledKeys: StoredKeyEntry[];
  authenticated: boolean;
  webCryptoSupported: boolean | null;
  persistenceMode: PersistenceMode;
  authNotice: string | null;
  busy: boolean;
  bootstrapController: (controllerId: string, bootstrapToken: string) => Promise<PublicKeyRecord>;
  enrollNewKey: (
    ownerType: OwnerType,
    ownerId: string,
    rotatePreviousKeyId?: string | null,
  ) => Promise<PublicKeyRecord>;
  verifyAndActivateKey: (entry: StoredKeyEntry) => Promise<void>;
  revokeAndClearKey: (keyId: string) => Promise<void>;
  signOut: () => void;
  apiGet: <T>(path: string) => Promise<T>;
  apiPost: <T>(path: string, body?: unknown) => Promise<T>;
  clearAuthNotice: () => void;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [enrolledKeys, setEnrolledKeys] = useState<StoredKeyEntry[]>([]);
  const [activeKey, setActiveKey] = useState<StoredKeyEntry | null>(null);
  const [authenticated, setAuthenticated] = useState(false);
  const [webCryptoSupported, setWebCryptoSupported] = useState<boolean | null>(null);
  const [persistenceMode, setPersistenceMode] = useState<PersistenceMode>('indexeddb');
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const verifyAndActivateKey = useCallback(async (entry: StoredKeyEntry) => {
    const chal = await publicRequest<{
      challenge_id: string;
      nonce: string;
      owner_type: OwnerType;
      owner_id: string;
      key_id: string;
      expires_at: number;
    }>('/auth/challenge', 'POST', {
      owner_type: entry.ownerType,
      owner_id: entry.ownerId,
      key_id: entry.keyId,
    });
    const payload = canonicalChallengePayload(
      chal.challenge_id,
      chal.nonce,
      chal.owner_type,
      chal.owner_id,
      chal.key_id,
      chal.expires_at,
    );
    const signature = await signPayload(entry.privateKey, payload);
    const ver = await publicRequest<{ authenticated: boolean }>('/auth/verify', 'POST', {
      challenge_id: chal.challenge_id,
      signature,
    });
    if (!ver.authenticated) {
      throw new Error('Challenge verification failed.');
    }
    setActiveKey(entry);
    setAuthenticated(true);
    setAuthNotice(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const supported = await isWebCryptoEd25519Supported();
      const { entries, mode } = await listKeyEntries();
      if (cancelled) return;
      setWebCryptoSupported(supported);
      setPersistenceMode(mode);
      setEnrolledKeys(entries);
      if (entries.length > 0) {
        const latest = entries[entries.length - 1];
        try {
          await verifyAndActivateKey(latest);
        } catch (err) {
          if (!cancelled) {
            setAuthenticated(false);
            setActiveKey(null);
            setAuthNotice(
              err instanceof Error
                ? `Stored key ${latest.keyId.slice(0, 8)}… could not authenticate (${err.message}). Re-enrollment required.`
                : 'Stored key could not authenticate. Re-enrollment required.',
            );
          }
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [verifyAndActivateKey]);

  const handleUnauthorized = useCallback(
    async (detail: string) => {
      if (activeKey) {
        await deleteKeyEntry(activeKey.keyId);
        setEnrolledKeys((prev) => prev.filter((k) => k.keyId !== activeKey.keyId));
      }
      setActiveKey(null);
      setAuthenticated(false);
      setAuthNotice(`Session key rejected (${detail}). Re-enroll or select another active key.`);
    },
    [activeKey],
  );

  const apiGet = useCallback(
    async <T,>(path: string): Promise<T> => {
      if (!activeKey) throw new Error('Not authenticated. Enroll or activate an Ed25519 key first.');
      return signedRequest<T>(activeKey, path, 'GET', undefined, handleUnauthorized);
    },
    [activeKey, handleUnauthorized],
  );

  const apiPost = useCallback(
    async <T,>(path: string, body?: unknown): Promise<T> => {
      if (!activeKey) throw new Error('Not authenticated. Enroll or activate an Ed25519 key first.');
      return signedRequest<T>(activeKey, path, 'POST', body, handleUnauthorized);
    },
    [activeKey, handleUnauthorized],
  );

  const bootstrapController = useCallback(
    async (controllerId: string, bootstrapToken: string): Promise<PublicKeyRecord> => {
      setBusy(true);
      try {
        const cleanCtrl = controllerId.trim();
        const kp = await generateNonExtractableEd25519Keypair();
        const timestamp = Math.floor(Date.now() / 1000);
        const nonce = randomNonce(16);
        const payload = canonicalKeyEnrollPayload(
          'controller',
          cleanCtrl,
          kp.publicKeyB64,
          timestamp,
          nonce,
        );
        const signature = await signPayload(kp.privateKey, payload);
        const rec = await publicRequest<PublicKeyRecord>('/keys/bootstrap', 'POST', {
          controller_id: cleanCtrl,
          bootstrap_token: bootstrapToken.trim(),
          public_key_b64: kp.publicKeyB64,
          timestamp,
          nonce,
          signature,
        });
        const entry: StoredKeyEntry = {
          keyId: rec.key_id,
          ownerType: 'controller',
          ownerId: cleanCtrl,
          publicKeyB64: rec.public_key_b64,
          privateKey: kp.privateKey,
          publicKey: kp.publicKey,
          createdAt: rec.created_at,
        };
        const mode = await saveKeyEntry(entry);
        setPersistenceMode(mode);
        setEnrolledKeys((prev) => [...prev, entry]);
        await verifyAndActivateKey(entry);
        return rec;
      } finally {
        setBusy(false);
      }
    },
    [verifyAndActivateKey],
  );

  const enrollNewKey = useCallback(
    async (
      ownerType: OwnerType,
      ownerId: string,
      rotatePreviousKeyId?: string | null,
    ): Promise<PublicKeyRecord> => {
      if (!activeKey) throw new Error('Active authenticated key required.');
      setBusy(true);
      try {
        const cleanId = ownerId.trim();
        const kp = await generateNonExtractableEd25519Keypair();
        const timestamp = Math.floor(Date.now() / 1000);
        const nonce = randomNonce(16);
        const payload = canonicalKeyEnrollPayload(
          ownerType,
          cleanId,
          kp.publicKeyB64,
          timestamp,
          nonce,
        );
        const signature = await signPayload(kp.privateKey, payload);
        const rec = await apiPost<PublicKeyRecord>('/keys/enroll', {
          owner_type: ownerType,
          owner_id: cleanId,
          public_key_b64: kp.publicKeyB64,
          timestamp,
          nonce,
          signature,
          rotate_previous_key_id: rotatePreviousKeyId || null,
        });
        const entry: StoredKeyEntry = {
          keyId: rec.key_id,
          ownerType,
          ownerId: cleanId,
          publicKeyB64: rec.public_key_b64,
          privateKey: kp.privateKey,
          publicKey: kp.publicKey,
          createdAt: rec.created_at,
        };
        const mode = await saveKeyEntry(entry);
        setPersistenceMode(mode);
        if (rotatePreviousKeyId) {
          await deleteKeyEntry(rotatePreviousKeyId);
          setEnrolledKeys((prev) => [
            ...prev.filter((k) => k.keyId !== rotatePreviousKeyId),
            entry,
          ]);
          if (activeKey.keyId === rotatePreviousKeyId) {
            await verifyAndActivateKey(entry);
          }
        } else {
          setEnrolledKeys((prev) => [...prev, entry]);
        }
        return rec;
      } finally {
        setBusy(false);
      }
    },
    [activeKey, apiPost, verifyAndActivateKey],
  );

  const revokeAndClearKey = useCallback(
    async (keyId: string) => {
      await apiPost(`/keys/${keyId}/revoke`, {});
      await deleteKeyEntry(keyId);
      setEnrolledKeys((prev) => prev.filter((k) => k.keyId !== keyId));
      if (activeKey?.keyId === keyId) {
        setActiveKey(null);
        setAuthenticated(false);
        setAuthNotice('Active key was revoked. Enroll or activate another key.');
      }
    },
    [activeKey, apiPost],
  );

  const signOut = useCallback(() => {
    setActiveKey(null);
    setAuthenticated(false);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        activeKey,
        enrolledKeys,
        authenticated,
        webCryptoSupported,
        persistenceMode,
        authNotice,
        busy,
        bootstrapController,
        enrollNewKey,
        verifyAndActivateKey,
        revokeAndClearKey,
        signOut,
        apiGet,
        apiPost,
        clearAuthNotice: () => setAuthNotice(null),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
