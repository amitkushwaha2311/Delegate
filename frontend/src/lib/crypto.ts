export type OwnerType = 'controller' | 'agent';

export type StoredKeyEntry = {
  keyId: string;
  ownerType: OwnerType;
  ownerId: string;
  publicKeyB64: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  createdAt: number;
};

export type PersistenceMode = 'indexeddb' | 'memory';

const DB_NAME = 'delegatex-keystore';
const DB_VERSION = 1;
const STORE_NAME = 'keys';
const ED25519_SPKI_PREFIX_LEN = 12;

const memoryStore = new Map<string, StoredKeyEntry>();

export function b64uEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function randomNonce(byteLength = 18): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return b64uEncode(buf);
}

export async function isWebCryptoEd25519Supported(): Promise<boolean> {
  if (typeof crypto === 'undefined' || !crypto.subtle) return false;
  try {
    const kp = (await crypto.subtle.generateKey(
      { name: 'Ed25519' } as AlgorithmIdentifier,
      false,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    return Boolean(kp?.privateKey && kp?.publicKey);
  } catch {
    return false;
  }
}

export async function generateNonExtractableEd25519Keypair(): Promise<{
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyB64: string;
}> {
  const kp = (await crypto.subtle.generateKey(
    { name: 'Ed25519' } as AlgorithmIdentifier,
    false,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const raw32 = spki.slice(ED25519_SPKI_PREFIX_LEN);
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyB64: b64uEncode(raw32),
  };
}

export async function signPayload(privateKey: CryptoKey, payload: Uint8Array): Promise<string> {
  const sig = await crypto.subtle.sign(
    { name: 'Ed25519' } as AlgorithmIdentifier,
    privateKey,
    payload as unknown as BufferSource,
  );
  return b64uEncode(new Uint8Array(sig));
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', bytes as unknown as BufferSource),
  );
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function canonicalKeyEnrollPayload(
  ownerType: OwnerType,
  ownerId: string,
  publicKeyB64: string,
  timestamp: number,
  nonce: string,
): Uint8Array {
  const json = JSON.stringify({
    nonce,
    owner_id: ownerId,
    owner_type: ownerType,
    public_key_b64: publicKeyB64,
    timestamp,
  });
  return new TextEncoder().encode(`DELEGATE-X:v1:key-enroll:${json}`);
}

export function canonicalChallengePayload(
  challengeId: string,
  nonce: string,
  ownerType: OwnerType,
  ownerId: string,
  keyId: string,
  expiresAt: number,
): Uint8Array {
  const json = JSON.stringify({
    challenge_id: challengeId,
    expires_at: expiresAt,
    key_id: keyId,
    nonce,
    owner_id: ownerId,
    owner_type: ownerType,
  });
  return new TextEncoder().encode(`DELEGATE-X:v1:challenge:${json}`);
}

export async function canonicalRequestPayload(
  method: string,
  path: string,
  rawBodyBytes: Uint8Array,
  timestamp: number,
  nonce: string,
  keyId: string,
): Promise<Uint8Array> {
  const bodySha = await sha256Hex(rawBodyBytes);
  const json = JSON.stringify({
    body_sha256: bodySha,
    key_id: keyId,
    method: method.toUpperCase(),
    nonce,
    path,
    timestamp,
  });
  return new TextEncoder().encode(`DELEGATE-X:v1:request:${json}`);
}

export async function buildSignedHeaders(
  entry: StoredKeyEntry,
  method: string,
  pathWithQuery: string,
  bodyText: string | null,
): Promise<Record<string, string>> {
  const pathname = pathWithQuery.split('?')[0];
  const rawBytes = bodyText ? new TextEncoder().encode(bodyText) : new Uint8Array(0);
  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = randomNonce(16);
  const payload = await canonicalRequestPayload(
    method,
    pathname,
    rawBytes,
    timestamp,
    nonce,
    entry.keyId,
  );
  const signature = await signPayload(entry.privateKey, payload);
  return {
    'Content-Type': 'application/json',
    'X-DELEGATE-KEY-ID': entry.keyId,
    'X-DELEGATE-TIMESTAMP': String(timestamp),
    'X-DELEGATE-NONCE': nonce,
    'X-DELEGATE-SIGNATURE': signature,
  };
}

function openKeyDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'keyId' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('Failed to open IndexedDB'));
  });
}

export async function saveKeyEntry(entry: StoredKeyEntry): Promise<PersistenceMode> {
  memoryStore.set(entry.keyId, entry);
  try {
    const db = await openKeyDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('IndexedDB put failed'));
    });
    db.close();
    return 'indexeddb';
  } catch {
    return 'memory';
  }
}

export async function listKeyEntries(): Promise<{
  entries: StoredKeyEntry[];
  mode: PersistenceMode;
}> {
  try {
    const db = await openKeyDb();
    const entries = await new Promise<StoredKeyEntry[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).getAll();
      req.onsuccess = () => resolve((req.result || []) as StoredKeyEntry[]);
      req.onerror = () => reject(req.error || new Error('IndexedDB getAll failed'));
    });
    db.close();
    for (const item of entries) {
      memoryStore.set(item.keyId, item);
    }
    return { entries, mode: 'indexeddb' };
  } catch {
    return { entries: Array.from(memoryStore.values()), mode: 'memory' };
  }
}

export async function deleteKeyEntry(keyId: string): Promise<void> {
  memoryStore.delete(keyId);
  try {
    const db = await openKeyDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).delete(keyId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error('IndexedDB delete failed'));
    });
    db.close();
  } catch {
    // Memory store already cleared.
  }
}
