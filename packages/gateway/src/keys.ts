import crypto from 'node:crypto';

export interface StoredApiKey {
  keyId: string;
  prefix: string;
  keyHashHex: string;
  projectId: string;
  projectRoot: string;
  label?: string;
  createdAt: string;
  revokedAt?: string;
}

export type MaybePromise<T> = T | Promise<T>;

export interface KeyStoreLike {
  generateKey(
    projectId: string,
    projectRoot: string,
    label?: string,
  ): MaybePromise<{ plaintextKey: string; record: StoredApiKey }>;
  authenticateBearerHeader(authHeader: string | undefined): MaybePromise<StoredApiKey | null>;
  revokeKey(keyId: string): MaybePromise<boolean>;
  rotateKey(keyId: string): MaybePromise<{ plaintextKey: string; record: StoredApiKey } | null>;
  listKeysForProject(projectId: string): MaybePromise<Array<Omit<StoredApiKey, 'keyHashHex'>>>;
  close?: () => Promise<void>;
}

export function mintApiKeyRecord(
  projectId: string,
  projectRoot: string,
  label?: string,
): { plaintextKey: string; record: StoredApiKey } {
  const rawBytes = crypto.randomBytes(32);
  const hex = rawBytes.toString('hex');
  const plaintextKey = `ba_live_${hex}`;
  const keyHashHex = crypto.createHash('sha256').update(plaintextKey, 'utf8').digest('hex');
  const keyId = crypto.randomUUID();

  const record: StoredApiKey = {
    keyId,
    prefix: plaintextKey.slice(0, 16),
    keyHashHex,
    projectId,
    projectRoot,
    ...(label ? { label } : {}),
    createdAt: new Date().toISOString(),
  };

  return { plaintextKey, record };
}

export function parseBearerToken(authHeader: string | undefined): {
  token: string;
  hashBuf: Buffer;
  hashHex: string;
} | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+(ba_live_[0-9a-f]{64})$/i.exec(authHeader.trim());
  if (!match?.[1]) return null;
  const token = match[1];
  const hashBuf = crypto.createHash('sha256').update(token, 'utf8').digest();
  return { token, hashBuf, hashHex: hashBuf.toString('hex') };
}

export class ApiKeyStore implements KeyStoreLike {
  private readonly records = new Map<string, StoredApiKey>();

  generateKey(
    projectId: string,
    projectRoot: string,
    label?: string,
  ): { plaintextKey: string; record: StoredApiKey } {
    const minted = mintApiKeyRecord(projectId, projectRoot, label);
    this.records.set(minted.record.keyId, minted.record);
    return minted;
  }

  authenticateBearerHeader(authHeader: string | undefined): StoredApiKey | null {
    const parsed = parseBearerToken(authHeader);
    if (!parsed) return null;

    for (const rec of this.records.values()) {
      const storedHash = Buffer.from(rec.keyHashHex, 'hex');
      if (
        storedHash.length === parsed.hashBuf.length &&
        crypto.timingSafeEqual(storedHash, parsed.hashBuf)
      ) {
        if (rec.revokedAt) return null;
        return rec;
      }
    }

    return null;
  }

  revokeKey(keyId: string): boolean {
    const rec = this.records.get(keyId);
    if (!rec || rec.revokedAt) return false;
    rec.revokedAt = new Date().toISOString();
    return true;
  }

  rotateKey(keyId: string): { plaintextKey: string; record: StoredApiKey } | null {
    const rec = this.records.get(keyId);
    if (!rec) return null;
    rec.revokedAt = new Date().toISOString();
    return this.generateKey(rec.projectId, rec.projectRoot, rec.label);
  }

  listKeysForProject(projectId: string): Array<Omit<StoredApiKey, 'keyHashHex'>> {
    return Array.from(this.records.values())
      .filter((r) => r.projectId === projectId)
      .map(({ keyHashHex: _omitted, ...safe }) => safe);
  }
}
