import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';

export const VAULT_SCHEMA_VERSION = 1;
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MIN_PASSPHRASE_LENGTH = 10;

export interface TeamVaultEnvelopeV1 {
  schema: 'eclipse-sftp-vault';
  version: 1;
  cipher: 'aes-256-gcm';
  kdf: {
    name: 'scrypt';
    n: number;
    r: number;
    p: number;
    saltB64: string;
  };
  workspaceScope: string;
  createdAt: string;
  ivB64: string;
  authTagB64: string;
  ciphertextB64: string;
}

function buildVaultAad(workspaceScope: string): Buffer {
  return Buffer.from(`eclipse-sftp-vault:v${VAULT_SCHEMA_VERSION}:${workspaceScope}`, 'utf8');
}

function deriveVaultKey(
  passphrase: string,
  salt: Buffer,
  params: { n: number; r: number; p: number },
): Buffer {
  return crypto.scryptSync(passphrase.normalize('NFKC'), salt, KEY_BYTES, {
    N: params.n,
    r: params.r,
    p: params.p,
    maxmem: SCRYPT_MAXMEM,
  });
}

/**
 * Encrypts team SFTP host profiles and credentials into an AES-256-GCM .sftp-vault envelope
 * safe to commit to Git without leaking passwords, private keys, or jump-host credentials.
 */
export function encryptTeamVault(
  payload: unknown,
  passphrase: string,
  workspaceScope = 'default',
): TeamVaultEnvelopeV1 {
  if (typeof passphrase !== 'string' || passphrase.trim().length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Team vault passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`);
  }
  const cleanScope = workspaceScope.trim() || 'default';
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveVaultKey(passphrase, salt, { n: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(buildVaultAad(cleanScope));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  key.fill(0);

  return {
    schema: 'eclipse-sftp-vault',
    version: VAULT_SCHEMA_VERSION,
    cipher: 'aes-256-gcm',
    kdf: {
      name: 'scrypt',
      n: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
      saltB64: salt.toString('base64'),
    },
    workspaceScope: cleanScope,
    createdAt: new Date().toISOString(),
    ivB64: iv.toString('base64'),
    authTagB64: authTag.toString('base64'),
    ciphertextB64: ciphertext.toString('base64'),
  };
}

/**
 * Authenticates and decrypts a .sftp-vault envelope using AES-256-GCM + AAD binding.
 */
export function decryptTeamVault<T = unknown>(
  envelopeOrJson: TeamVaultEnvelopeV1 | string,
  passphrase: string,
  expectedWorkspaceScope?: string,
): T {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('Team vault passphrase is required to unlock .sftp-vault.');
  }

  let env: TeamVaultEnvelopeV1;
  try {
    env = typeof envelopeOrJson === 'string'
      ? (JSON.parse(envelopeOrJson) as TeamVaultEnvelopeV1)
      : envelopeOrJson;
  } catch {
    throw new Error('Malformed .sftp-vault file: invalid JSON.');
  }

  if (
    !env ||
    env.schema !== 'eclipse-sftp-vault' ||
    env.version !== VAULT_SCHEMA_VERSION ||
    env.cipher !== 'aes-256-gcm' ||
    !env.kdf ||
    env.kdf.name !== 'scrypt'
  ) {
    throw new Error('Unsupported or corrupted .sftp-vault schema header.');
  }

  const { n, r, p, saltB64 } = env.kdf;
  if (!Number.isInteger(n) || n < 16384 || n > 131072 || (n & (n - 1)) !== 0 || !Number.isInteger(r) || r < 1 || r > 16 || !Number.isInteger(p) || p < 1 || p > 4) {
    throw new Error('Invalid .sftp-vault scrypt KDF parameters.');
  }

  if (expectedWorkspaceScope && env.workspaceScope !== expectedWorkspaceScope) {
    throw new Error(
      `Vault workspace scope mismatch: expected "${expectedWorkspaceScope}", found "${env.workspaceScope}".`,
    );
  }

  const salt = Buffer.from(saltB64, 'base64');
  const iv = Buffer.from(env.ivB64, 'base64');
  const authTag = Buffer.from(env.authTagB64, 'base64');
  const ciphertext = Buffer.from(env.ciphertextB64, 'base64');

  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || authTag.length !== TAG_BYTES) {
    throw new Error('Corrupted .sftp-vault cryptographic nonce, salt, or GCM tag length.');
  }

  const key = deriveVaultKey(passphrase, salt, { n, r, p });
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(buildVaultAad(env.workspaceScope));
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(decrypted.toString('utf8')) as T;
  } catch {
    throw new Error('Failed to unlock .sftp-vault: wrong passphrase or tampered ciphertext.');
  } finally {
    key.fill(0);
  }
}

export async function writeTeamVaultFile(
  vaultFilePath: string,
  payload: unknown,
  passphrase: string,
  workspaceScope = 'default',
): Promise<TeamVaultEnvelopeV1> {
  const envelope = encryptTeamVault(payload, passphrase, workspaceScope);
  await fs.writeFile(vaultFilePath, JSON.stringify(envelope, null, 2) + '\n', 'utf8');
  return envelope;
}

export async function readTeamVaultFile<T = unknown>(
  vaultFilePath: string,
  passphrase: string,
  expectedWorkspaceScope?: string,
): Promise<T> {
  const raw = await fs.readFile(vaultFilePath, 'utf8');
  return decryptTeamVault<T>(raw, passphrase, expectedWorkspaceScope);
}
