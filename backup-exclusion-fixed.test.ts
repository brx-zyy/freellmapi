import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { initDb, getDb } from '../../db/index.js';
import { createUser, createSession, validateSession, userCount } from '../../services/auth.js';
import { createBackup, restoreBackup } from '../../services/backups.js';

describe('CI regression: bracket-quoted excluded-table writes are rejected', () => {
  let dataDir = '';
  let token = '';

  beforeAll(() => {
    process.env.ENCRYPTION_KEY = '0'.repeat(64);
    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'freeapi-restore-fixed-ci-'));
    process.env.FREEAPI_DB_PATH = path.join(dataDir, 'freeapi.db');
    initDb(':memory:');
    const victim = createUser('victim@example.test', 'VictimPassword123!');
    token = createSession(victim.userId);
  });

  afterAll(() => {
    delete process.env.FREEAPI_DB_PATH;
    delete process.env.ENCRYPTION_KEY;
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  it('rejects DELETE FROM [users] and preserves the account and session', () => {
    const backup = createBackup(getDb());
    const row = getDb().prepare('SELECT filepath FROM backups WHERE id = ?').get(backup.id) as { filepath: string };
    fs.appendFileSync(row.filepath, '\nDELETE FROM [users];\n', 'utf8');

    expect(() => restoreBackup(getDb(), backup.id)).toThrow(/backups never include/i);
    expect(userCount()).toBe(1);
    expect(validateSession(token)?.email).toBe('victim@example.test');
    console.log('FIX CONFIRMED: bracket-quoted DELETE was rejected; user and session remain intact.');
  });
});

