import * as crypto from 'node:crypto';

export const TOKEN_PREFIX = 'SFTP1';
export const SUPPORTED_VERSION = 1;

/**
 * Official Eclipse Technology Ed25519 production public key (32 raw bytes in base64url).
 * Compatible with eclipse_license_factory.py and /espace-client/.
 */
export const DEFAULT_PUBLIC_KEY_B64U = 'hm8mku9ZtG4dk0ZCyuC1utvKG5xmpjwSq09-JT0Cjbs';

export const DEFAULT_PRO_FEATURES: readonly string[] = [
  'prod_safety_lock',
  'pre_deploy_snapshot',
  'jump_host',
  'encrypted_vault',
];

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const B64U_RE = /^[A-Za-z0-9_-]+$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

export type LicenseStatus =
  | 'valid'
  | 'missing'
  | 'malformed'
  | 'invalid_signature'
  | 'invalid_payload'
  | 'expired'
  | 'unconfigured_public_key';

export interface SftpLicensePayload {
  v: number;
  lid: string;
  plan: string;
  email_hash: string;
  issued_at: string;
  seats: number;
  features: string[];
  expires_at?: string;
  product?: string;
}

export interface LicenseVerificationResult {
  valid: boolean;
  status: LicenseStatus;
  payload: SftpLicensePayload | null;
  errorMessage: string;
}

export function encodeBase64Url(data: Uint8Array | Buffer): string {
  return Buffer.from(data)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export function decodeBase64Url(encoded: string): Buffer | null {
  const cleaned = encoded.trim();
  if (!cleaned || !B64U_RE.test(cleaned)) {
    return null;
  }
  const remainder = cleaned.length % 4;
  if (remainder === 1) {
    return null;
  }
  const padded = cleaned.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - remainder) % 4);
  return Buffer.from(padded, 'base64');
}

export function redactToken(token: string): string {
  const trimmed = token.trim();
  if (!trimmed) {
    return '<empty>';
  }
  if (trimmed.length <= 18) {
    return `${trimmed.slice(0, 6)}...<redacted>`;
  }
  return `${trimmed.slice(0, 10)}...${trimmed.slice(-6)}`;
}

function parseAndValidateClaims(payloadBytes: Buffer, nowIso?: string): LicenseVerificationResult {
  let rawObj: unknown;
  try {
    rawObj = JSON.parse(payloadBytes.toString('utf8'));
  } catch {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'License payload is not valid UTF-8 JSON.',
    };
  }

  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'License payload must decode to a JSON object.',
    };
  }

  const decoded = rawObj as Record<string, unknown>;
  const version = decoded.v === undefined ? SUPPORTED_VERSION : decoded.v;
  if (!Number.isInteger(version) || version !== SUPPORTED_VERSION) {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'Unsupported license payload version.',
    };
  }

  if (typeof decoded.plan !== 'string' || !decoded.plan.trim()) {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'License payload is missing a valid plan claim.',
    };
  }

  if (typeof decoded.email_hash !== 'string' || !SHA256_HEX_RE.test(decoded.email_hash)) {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'License payload email_hash must be a 64-character lowercase SHA-256 hex digest.',
    };
  }

  if (typeof decoded.issued_at !== 'string' || !ISO_UTC_RE.test(decoded.issued_at) || Number.isNaN(Date.parse(decoded.issued_at))) {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'License payload issued_at must be a valid ISO-8601 timestamp.',
    };
  }

  if (typeof decoded.seats !== 'number' || !Number.isInteger(decoded.seats) || decoded.seats < 1) {
    return {
      valid: false,
      status: 'invalid_payload',
      payload: null,
      errorMessage: 'License payload seats must be an integer >= 1.',
    };
  }

  let lid = '';
  if (decoded.lid !== undefined) {
    if (typeof decoded.lid !== 'string') {
      return {
        valid: false,
        status: 'invalid_payload',
        payload: null,
        errorMessage: 'License payload lid must be a string.',
      };
    }
    lid = decoded.lid.trim();
  }

  let product: string | undefined;
  const rawAppOrProduct = decoded.app !== undefined ? decoded.app : decoded.product;
  if (rawAppOrProduct !== undefined) {
    if (typeof rawAppOrProduct !== 'string' || !rawAppOrProduct.trim()) {
      return {
        valid: false,
        status: 'invalid_payload',
        payload: null,
        errorMessage: 'License payload app/product claim must be a non-empty string when provided.',
      };
    }
    const normalizedProd = rawAppOrProduct.trim().toLowerCase();
    if (normalizedProd !== 'sftp_safe_deploy' && normalizedProd !== 'sftp-safe-deploy' && normalizedProd !== 'vscode-sftp-safe-deploy') {
      return {
        valid: false,
        status: 'invalid_payload',
        payload: null,
        errorMessage: `License app/product "${rawAppOrProduct}" does not match Eclipse SFTP Safe Deploy.`,
      };
    }
    product = rawAppOrProduct.trim();
  }

  let expiresAt: string | undefined;
  if (decoded.expires_at !== undefined && decoded.expires_at !== null) {
    if (typeof decoded.expires_at !== 'string' || !ISO_UTC_RE.test(decoded.expires_at) || Number.isNaN(Date.parse(decoded.expires_at))) {
      return {
        valid: false,
        status: 'invalid_payload',
        payload: null,
        errorMessage: 'License payload expires_at must be a valid ISO-8601 timestamp.',
      };
    }
    expiresAt = decoded.expires_at;
    const referenceMs = nowIso ? Date.parse(nowIso) : Date.now();
    if (Date.parse(expiresAt) < referenceMs) {
      return {
        valid: false,
        status: 'expired',
        payload: null,
        errorMessage: `License expired at ${expiresAt}.`,
      };
    }
  }

  let features = [...DEFAULT_PRO_FEATURES];
  if (decoded.features !== undefined) {
    if (!Array.isArray(decoded.features) || decoded.features.some((f) => typeof f !== 'string' || !f.trim())) {
      return {
        valid: false,
        status: 'invalid_payload',
        payload: null,
        errorMessage: 'License payload features must be an array of non-empty strings.',
      };
    }
    features = Array.from(new Set(decoded.features.map((f: string) => f.trim())));
  }

  return {
    valid: true,
    status: 'valid',
    errorMessage: '',
    payload: {
      v: SUPPORTED_VERSION,
      lid,
      plan: decoded.plan.trim(),
      email_hash: decoded.email_hash,
      issued_at: decoded.issued_at.trim(),
      seats: decoded.seats,
      features,
      ...(expiresAt ? { expires_at: expiresAt } : {}),
      ...(product ? { product } : {}),
    },
  };
}

/**
 * Synchronous 100% offline Ed25519 verification via Node native crypto.
 */
export function verifySftpLicense(
  token: string,
  publicKeyB64u: string = DEFAULT_PUBLIC_KEY_B64U,
  nowIso?: string,
): LicenseVerificationResult {
  const trimmedToken = token.trim();
  if (!trimmedToken) {
    return {
      valid: false,
      status: 'missing',
      payload: null,
      errorMessage: 'No SFTP1 license key configured.',
    };
  }

  const cleanPubKey = publicKeyB64u.trim();
  if (!cleanPubKey) {
    return {
      valid: false,
      status: 'unconfigured_public_key',
      payload: null,
      errorMessage: 'Ed25519 public key is empty.',
    };
  }

  const rawPubKey = decodeBase64Url(cleanPubKey);
  if (!rawPubKey || rawPubKey.length !== 32) {
    return {
      valid: false,
      status: 'unconfigured_public_key',
      payload: null,
      errorMessage: 'Configured Ed25519 public key must decode to 32 raw bytes.',
    };
  }

  const parts = trimmedToken.split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX || !parts[1] || !parts[2]) {
    return {
      valid: false,
      status: 'malformed',
      payload: null,
      errorMessage: `License token must match ${TOKEN_PREFIX}.<payload>.<signature>.`,
    };
  }

  const [prefix, payloadB64u, signatureB64u] = parts;
  const payloadBytes = decodeBase64Url(payloadB64u);
  const signatureBytes = decodeBase64Url(signatureB64u);
  if (!payloadBytes || !signatureBytes) {
    return {
      valid: false,
      status: 'malformed',
      payload: null,
      errorMessage: 'License token contains invalid base64url segments.',
    };
  }

  if (signatureBytes.length !== 64) {
    return {
      valid: false,
      status: 'invalid_signature',
      payload: null,
      errorMessage: 'Ed25519 signature must decode to exactly 64 bytes.',
    };
  }

  try {
    const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, rawPubKey]);
    const keyObject = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    const signingInput = Buffer.from(`${prefix}.${payloadB64u}`, 'ascii');
    const isValidSig = crypto.verify(null, signingInput, keyObject, signatureBytes);
    if (!isValidSig) {
      return {
        valid: false,
        status: 'invalid_signature',
        payload: null,
        errorMessage: 'Ed25519 signature verification failed.',
      };
    }
  } catch {
    return {
      valid: false,
      status: 'invalid_signature',
      payload: null,
      errorMessage: 'Ed25519 cryptographic verification failed.',
    };
  }

  return parseAndValidateClaims(payloadBytes, nowIso);
}

/**
 * Async WebCrypto SubtleCrypto Ed25519 verification (cross-check parity with browser runtimes).
 */
export async function verifySftpLicenseWebCrypto(
  token: string,
  publicKeyB64u: string = DEFAULT_PUBLIC_KEY_B64U,
  nowIso?: string,
): Promise<LicenseVerificationResult> {
  const trimmedToken = token.trim();
  if (!trimmedToken) {
    return { valid: false, status: 'missing', payload: null, errorMessage: 'No SFTP1 license key configured.' };
  }
  const rawPubKey = decodeBase64Url(publicKeyB64u.trim());
  if (!rawPubKey || rawPubKey.length !== 32) {
    return {
      valid: false,
      status: 'unconfigured_public_key',
      payload: null,
      errorMessage: 'Configured Ed25519 public key must decode to 32 raw bytes.',
    };
  }
  const parts = trimmedToken.split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX || !parts[1] || !parts[2]) {
    return {
      valid: false,
      status: 'malformed',
      payload: null,
      errorMessage: `License token must match ${TOKEN_PREFIX}.<payload>.<signature>.`,
    };
  }
  const [prefix, payloadB64u, signatureB64u] = parts;
  const payloadBytes = decodeBase64Url(payloadB64u);
  const signatureBytes = decodeBase64Url(signatureB64u);
  if (!payloadBytes || !signatureBytes) {
    return { valid: false, status: 'malformed', payload: null, errorMessage: 'Invalid base64url segments.' };
  }
  if (signatureBytes.length !== 64) {
    return { valid: false, status: 'invalid_signature', payload: null, errorMessage: 'Invalid signature length.' };
  }

  try {
    const cryptoKey = await crypto.webcrypto.subtle.importKey(
      'raw',
      new Uint8Array(rawPubKey),
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const signingInput = new TextEncoder().encode(`${prefix}.${payloadB64u}`);
    const ok = await crypto.webcrypto.subtle.verify(
      { name: 'Ed25519' },
      cryptoKey,
      new Uint8Array(signatureBytes),
      signingInput,
    );
    if (!ok) {
      return {
        valid: false,
        status: 'invalid_signature',
        payload: null,
        errorMessage: 'Ed25519 signature verification failed.',
      };
    }
  } catch {
    return {
      valid: false,
      status: 'invalid_signature',
      payload: null,
      errorMessage: 'WebCrypto Ed25519 verification failed.',
    };
  }

  return parseAndValidateClaims(payloadBytes, nowIso);
}

const FEATURE_EQUIVALENTS: Record<string, readonly string[]> = {
  prod_safety_lock: ['prod_safety_lock'],
  pre_deploy_snapshot: ['pre_deploy_snapshot', 'snapshots_rollback'],
  snapshots_rollback: ['pre_deploy_snapshot', 'snapshots_rollback'],
  jump_host: ['jump_host'],
  encrypted_vault: ['encrypted_vault', 'team_vault'],
  team_vault: ['encrypted_vault', 'team_vault'],
};

export function hasProFeature(result: LicenseVerificationResult, feature: string): boolean {
  if (!result.valid || !result.payload) {
    return false;
  }
  const accepted = FEATURE_EQUIVALENTS[feature] ?? [feature];
  return accepted.some((f) => result.payload!.features.includes(f));
}

/**
 * Deterministic test helper to generate ephemeral keypairs and sign SFTP1 tokens in unit tests.
 */
export function generateEphemeralKeypairB64u(): { publicKeyB64u: string; privateSeedB64u: string } {
  const seed = crypto.randomBytes(32);
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const pubSpki = crypto.createPublicKey(privKey).export({ format: 'der', type: 'spki' }) as Buffer;
  const rawPub = pubSpki.subarray(ED25519_SPKI_PREFIX.length);
  return {
    publicKeyB64u: encodeBase64Url(rawPub),
    privateSeedB64u: encodeBase64Url(seed),
  };
}

export function signTestSftpToken(
  privateSeedB64u: string,
  claims: {
    email: string;
    plan?: string;
    seats?: number;
    lid?: string;
    issuedAt?: string;
    expiresAt?: string;
    features?: string[];
    product?: string;
  },
): string {
  const seed = decodeBase64Url(privateSeedB64u);
  if (!seed || seed.length !== 32) {
    throw new Error('Ed25519 seed must decode to 32 bytes.');
  }
  const emailHash = crypto.createHash('sha256').update(claims.email.trim().toLowerCase(), 'utf8').digest('hex');
  const payloadObj: Record<string, unknown> = {
    email_hash: emailHash,
    features: claims.features ?? [...DEFAULT_PRO_FEATURES],
    issued_at: claims.issuedAt ?? '2026-11-29T18:00:00Z',
    lid: claims.lid ?? `sftp_${crypto.randomBytes(8).toString('hex')}`,
    plan: claims.plan ?? 'pro_lifetime',
    seats: claims.seats ?? 1,
    v: SUPPORTED_VERSION,
  };
  if (claims.expiresAt) {
    payloadObj.expires_at = claims.expiresAt;
  }
  if (claims.product) {
    payloadObj.product = claims.product;
  }
  const sortedKeys = Object.keys(payloadObj).sort();
  const canonical: Record<string, unknown> = {};
  for (const k of sortedKeys) {
    canonical[k] = payloadObj[k];
  }
  const payloadB64u = encodeBase64Url(Buffer.from(JSON.stringify(canonical), 'utf8'));
  const signingInput = Buffer.from(`${TOKEN_PREFIX}.${payloadB64u}`, 'ascii');
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const sig = crypto.sign(null, signingInput, privKey);
  return `${TOKEN_PREFIX}.${payloadB64u}.${encodeBase64Url(sig)}`;
}
