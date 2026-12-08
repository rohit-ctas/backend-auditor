import crypto from 'node:crypto';
import { type Collection, type Db, MongoClient } from 'mongodb';
import {
  type KeyStoreLike,
  mintApiKeyRecord,
  parseBearerToken,
  type StoredApiKey,
} from './keys.js';

export interface MongoStoreOptions {
  mongoUrl: string;
  dbName?: string;
}

export class MongoApiKeyStore implements KeyStoreLike {
  private readonly client: MongoClient;
  private readonly dbName?: string;
  private db: Db | null = null;
  private collection: Collection<StoredApiKey> | null = null;

  constructor(options: MongoStoreOptions) {
    this.client = new MongoClient(options.mongoUrl, {
      serverSelectionTimeoutMS: 8000,
    });
    this.dbName = options.dbName;
  }

  async connect(): Promise<void> {
    if (this.collection) return;
    await this.client.connect();
    this.db = this.dbName ? this.client.db(this.dbName) : this.client.db();
    await this.db.command({ ping: 1 });
    this.collection = this.db.collection<StoredApiKey>('api_keys');
    await this.collection.createIndex({ keyId: 1 }, { unique: true });
    await this.collection.createIndex({ keyHashHex: 1 }, { unique: true });
    await this.collection.createIndex({ projectId: 1 });
  }

  private async getCollection(): Promise<Collection<StoredApiKey>> {
    if (!this.collection) {
      await this.connect();
    }
    if (!this.collection) {
      throw new Error('MongoApiKeyStore failed to initialize collection');
    }
    return this.collection;
  }

  async generateKey(
    projectId: string,
    projectRoot: string,
    label?: string,
  ): Promise<{ plaintextKey: string; record: StoredApiKey }> {
    const col = await this.getCollection();
    const minted = mintApiKeyRecord(projectId, projectRoot, label);
    await col.insertOne({ ...minted.record });
    return minted;
  }

  async authenticateBearerHeader(authHeader: string | undefined): Promise<StoredApiKey | null> {
    const parsed = parseBearerToken(authHeader);
    if (!parsed) return null;

    const col = await this.getCollection();
    const rec = await col.findOne({ keyHashHex: parsed.hashHex });
    if (!rec) return null;

    const storedHash = Buffer.from(rec.keyHashHex, 'hex');
    if (
      storedHash.length !== parsed.hashBuf.length ||
      !crypto.timingSafeEqual(storedHash, parsed.hashBuf)
    ) {
      return null;
    }

    if (rec.revokedAt) return null;
    return rec;
  }

  async revokeKey(keyId: string): Promise<boolean> {
    const col = await this.getCollection();
    const res = await col.updateOne(
      { keyId, revokedAt: { $exists: false } },
      { $set: { revokedAt: new Date().toISOString() } },
    );
    return res.modifiedCount > 0;
  }

  async rotateKey(keyId: string): Promise<{ plaintextKey: string; record: StoredApiKey } | null> {
    const col = await this.getCollection();
    const existing = await col.findOne({ keyId });
    if (!existing) return null;

    await col.updateOne({ keyId }, { $set: { revokedAt: new Date().toISOString() } });
    return this.generateKey(existing.projectId, existing.projectRoot, existing.label);
  }

  async listKeysForProject(projectId: string): Promise<Array<Omit<StoredApiKey, 'keyHashHex'>>> {
    const col = await this.getCollection();
    const docs = await col.find({ projectId }, { projection: { _id: 0, keyHashHex: 0 } }).toArray();
    return docs;
  }

  async close(): Promise<void> {
    this.collection = null;
    this.db = null;
    await this.client.close();
  }
}
