import * as path from 'node:path';

export interface SftpJumpHostConfig {
  host: string;
  port?: number;
  username: string;
  password?: string;
  privateKeyPath?: string;
  privateKeyPem?: string;
  passphrase?: string;
  agent?: string;
  connectTimeoutMs?: number;
}

export interface SftpProfile {
  name: string;
  protocol: 'sftp';
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKeyPath?: string;
  privateKeyPem?: string;
  passphrase?: string;
  agent?: string;
  remotePath: string;
  localSubPath?: string;
  uploadOnSave: boolean;
  production: boolean;
  environment: 'dev' | 'staging' | 'production';
  ignore: string[];
  sensitivePatterns: string[];
  allowedSensitiveFiles: string[];
  jumpHost?: SftpJumpHostConfig[];
  connectTimeoutMs: number;
}

export interface ParsedSftpConfig {
  defaultProfile: string;
  profiles: SftpProfile[];
}

export const DEFAULT_IGNORE_PATTERNS: readonly string[] = [
  '.git',
  '.git/**',
  '.vscode',
  '.vscode/**',
  'node_modules',
  'node_modules/**',
  '.DS_Store',
  '.sftp-vault',
];

export const DEFAULT_SENSITIVE_PATTERNS: readonly string[] = [
  '.env',
  '.env.*',
  'wp-config.php',
  'config.php',
  'id_rsa',
  'id_ed25519',
  '*.pem',
  '*.key',
  '.sftp-vault',
];

function normalizePosixRemotePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error('remotePath must be a non-empty string.');
  }
  const withSlashes = trimmed.replace(/\\/g, '/');
  const normalized = path.posix.normalize(withSlashes.startsWith('/') ? withSlashes : `/${withSlashes}`);
  if (normalized === '/') {
    return '/';
  }
  return normalized.replace(/\/+$/, '');
}

function normalizeJumpHostList(raw: unknown): SftpJumpHostConfig[] | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  const entries = Array.isArray(raw) ? raw : [raw];
  if (entries.length === 0) {
    return undefined;
  }
  return entries.map((entry, idx) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Invalid jumpHost entry at index ${idx}: expected an object.`);
    }
    const obj = entry as Record<string, unknown>;
    const host = typeof obj.host === 'string' ? obj.host.trim() : '';
    const username = typeof obj.username === 'string' ? obj.username.trim() : '';
    if (!host) {
      throw new Error(`Invalid jumpHost at index ${idx}: host is required.`);
    }
    if (!username) {
      throw new Error(`Invalid jumpHost at index ${idx}: username is required.`);
    }
    const port = obj.port === undefined ? 22 : Number(obj.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid jumpHost port at index ${idx}: expected integer 1..65535.`);
    }
    const connectTimeoutMs = obj.connectTimeoutMs === undefined ? 15000 : Number(obj.connectTimeoutMs);
    return {
      host,
      port,
      username,
      password: typeof obj.password === 'string' ? obj.password : undefined,
      privateKeyPath: typeof obj.privateKeyPath === 'string' ? obj.privateKeyPath.trim() : undefined,
      privateKeyPem: typeof obj.privateKeyPem === 'string' ? obj.privateKeyPem : undefined,
      passphrase: typeof obj.passphrase === 'string' ? obj.passphrase : undefined,
      agent: typeof obj.agent === 'string' ? obj.agent.trim() : undefined,
      connectTimeoutMs: Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0 ? connectTimeoutMs : 15000,
    };
  });
}

export function normalizeProfile(raw: unknown, fallbackName = 'default'): SftpProfile {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Profile "${fallbackName}" must be a JSON object.`);
  }
  const obj = raw as Record<string, unknown>;
  const name = typeof obj.name === 'string' && obj.name.trim() ? obj.name.trim() : fallbackName;
  const protocolRaw = obj.protocol === undefined ? 'sftp' : String(obj.protocol).trim().toLowerCase();
  if (protocolRaw !== 'sftp') {
    throw new Error(`Profile "${name}" uses unsupported protocol "${protocolRaw}". Only "sftp" is supported.`);
  }

  const host = typeof obj.host === 'string' ? obj.host.trim() : '';
  if (!host) {
    throw new Error(`Profile "${name}" is missing a valid "host".`);
  }

  const username = typeof obj.username === 'string' ? obj.username.trim() : '';
  if (!username) {
    throw new Error(`Profile "${name}" is missing a valid "username".`);
  }

  const port = obj.port === undefined ? 22 : Number(obj.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Profile "${name}" has an invalid "port" (expected 1..65535).`);
  }

  const remotePathRaw = typeof obj.remotePath === 'string' ? obj.remotePath : '';
  const remotePath = normalizePosixRemotePath(remotePathRaw);

  const envRaw = typeof obj.environment === 'string' ? obj.environment.trim().toLowerCase() : '';
  const isProdExplicit = obj.production === true || envRaw === 'production' || envRaw === 'prod';
  const environment: 'dev' | 'staging' | 'production' = isProdExplicit
    ? 'production'
    : envRaw === 'staging'
      ? 'staging'
      : 'dev';

  const ignore = Array.isArray(obj.ignore)
    ? obj.ignore.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map((s) => s.trim())
    : [...DEFAULT_IGNORE_PATTERNS];

  const sensitivePatterns = Array.isArray(obj.sensitivePatterns)
    ? obj.sensitivePatterns.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map((s) => s.trim())
    : [...DEFAULT_SENSITIVE_PATTERNS];

  const allowedSensitiveFiles = Array.isArray(obj.allowedSensitiveFiles)
    ? obj.allowedSensitiveFiles.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map((s) => s.trim())
    : [];

  const connectTimeoutMs = obj.connectTimeoutMs === undefined ? 15000 : Number(obj.connectTimeoutMs);

  return {
    name,
    protocol: 'sftp',
    host,
    port,
    username,
    password: typeof obj.password === 'string' ? obj.password : undefined,
    privateKeyPath: typeof obj.privateKeyPath === 'string' ? obj.privateKeyPath.trim() : undefined,
    privateKeyPem: typeof obj.privateKeyPem === 'string' ? obj.privateKeyPem : undefined,
    passphrase: typeof obj.passphrase === 'string' ? obj.passphrase : undefined,
    agent: typeof obj.agent === 'string' ? obj.agent.trim() : undefined,
    remotePath,
    localSubPath: typeof obj.localSubPath === 'string' && obj.localSubPath.trim() ? obj.localSubPath.trim() : undefined,
    uploadOnSave: Boolean(obj.uploadOnSave),
    production: isProdExplicit,
    environment,
    ignore,
    sensitivePatterns,
    allowedSensitiveFiles,
    jumpHost: normalizeJumpHostList(obj.jumpHost),
    connectTimeoutMs: Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0 ? connectTimeoutMs : 15000,
  };
}

export function parseSftpConfig(input: string | unknown): ParsedSftpConfig {
  const parsed = typeof input === 'string' ? (JSON.parse(input) as unknown) : input;
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('SFTP configuration must be a JSON object or non-empty array of profiles.');
  }

  if (Array.isArray(parsed)) {
    if (parsed.length === 0) {
      throw new Error('SFTP configuration array cannot be empty.');
    }
    const profiles = parsed.map((item, idx) => normalizeProfile(item, `profile-${idx + 1}`));
    ensureUniqueProfileNames(profiles);
    return {
      defaultProfile: profiles[0].name,
      profiles,
    };
  }

  const record = parsed as Record<string, unknown>;
  if (record.profiles && typeof record.profiles === 'object' && !Array.isArray(record.profiles)) {
    const profileMap = record.profiles as Record<string, unknown>;
    const baseShared: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(record)) {
      if (key !== 'profiles' && key !== 'defaultProfile') {
        baseShared[key] = val;
      }
    }
    const entries = Object.entries(profileMap);
    if (entries.length === 0) {
      throw new Error('SFTP "profiles" map cannot be empty.');
    }
    const profiles = entries.map(([profileName, overrideObj]) => {
      if (!overrideObj || typeof overrideObj !== 'object' || Array.isArray(overrideObj)) {
        throw new Error(`Profile "${profileName}" in profiles map must be an object.`);
      }
      return normalizeProfile({ ...baseShared, ...(overrideObj as Record<string, unknown>), name: profileName }, profileName);
    });
    ensureUniqueProfileNames(profiles);
    const requestedDefault = typeof record.defaultProfile === 'string' ? record.defaultProfile.trim() : '';
    const defaultProfile = profiles.some((p) => p.name === requestedDefault)
      ? requestedDefault
      : profiles[0].name;
    return { defaultProfile, profiles };
  }

  const single = normalizeProfile(record, 'default');
  return {
    defaultProfile: single.name,
    profiles: [single],
  };
}

function ensureUniqueProfileNames(profiles: SftpProfile[]): void {
  const seen = new Set<string>();
  for (const p of profiles) {
    if (seen.has(p.name)) {
      throw new Error(`Duplicate SFTP profile name "${p.name}".`);
    }
    seen.add(p.name);
  }
}

export function toRelativePosixWorkspacePath(workspaceRoot: string, localFilePath: string): string {
  const resolvedRoot = path.resolve(workspaceRoot);
  const resolvedFile = path.resolve(localFilePath);
  const rel = path.relative(resolvedRoot, resolvedFile);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Refusing path outside workspace root: "${localFilePath}"`);
  }
  const posixRel = rel.split(path.sep).join('/');
  const segments = posixRel.split('/');
  if (segments.some((seg) => seg === '..' || seg === '')) {
    throw new Error(`Unsafe relative workspace path: "${posixRel}"`);
  }
  return posixRel;
}

export function resolveRemoteTarget(
  profile: SftpProfile,
  workspaceRoot: string,
  localFilePath: string,
): { relativePosixPath: string; remoteFilePath: string } {
  let relPosix = toRelativePosixWorkspacePath(workspaceRoot, localFilePath);
  if (profile.localSubPath) {
    const cleanSub = profile.localSubPath.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (cleanSub) {
      if (relPosix === cleanSub) {
        throw new Error(`Target "${localFilePath}" points to localSubPath directory itself, not a file.`);
      }
      const prefix = `${cleanSub}/`;
      if (!relPosix.startsWith(prefix)) {
        throw new Error(`File "${relPosix}" is outside profile localSubPath "${cleanSub}".`);
      }
      relPosix = relPosix.slice(prefix.length);
    }
  }

  const baseRemote = profile.remotePath === '/' ? '' : profile.remotePath;
  const joined = path.posix.normalize(`${baseRemote}/${relPosix}`);
  const expectedPrefix = profile.remotePath === '/' ? '/' : `${profile.remotePath}/`;
  if (profile.remotePath !== '/' && !joined.startsWith(expectedPrefix)) {
    throw new Error(`Path traversal blocked: "${joined}" escapes remotePath "${profile.remotePath}".`);
  }
  return {
    relativePosixPath: relPosix,
    remoteFilePath: joined,
  };
}

export function globPatternToRegExp(pattern: string): RegExp {
  const trimmed = pattern.trim().replace(/\\/g, '/').replace(/^\/+/, '');
  let regexStr = '^';
  let i = 0;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === '*' && trimmed[i + 1] === '*') {
      if (trimmed[i + 2] === '/') {
        regexStr += '(?:.*/)?';
        i += 3;
      } else {
        regexStr += '.*';
        i += 2;
      }
    } else if (ch === '*') {
      regexStr += '[^/]*';
      i += 1;
    } else if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
    } else if ('+.^$()[]{}|'.includes(ch)) {
      regexStr += `\\${ch}`;
      i += 1;
    } else {
      regexStr += ch;
      i += 1;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

export function matchesPathOrBasename(relativePosixPath: string, patterns: readonly string[]): boolean {
  const cleanRel = relativePosixPath.replace(/\\/g, '/').replace(/^\/+/, '');
  const base = path.posix.basename(cleanRel);
  for (const pat of patterns) {
    const cleanPat = pat.trim().replace(/\\/g, '/').replace(/^\/+/, '');
    if (!cleanPat) {
      continue;
    }
    const rx = globPatternToRegExp(cleanPat);
    if (cleanPat.includes('/')) {
      if (rx.test(cleanRel)) {
        return true;
      }
    } else if (rx.test(base) || rx.test(cleanRel) || cleanRel.split('/').some((seg) => rx.test(seg))) {
      return true;
    }
  }
  return false;
}

export function isIgnoredPath(relativePosixPath: string, ignorePatterns: readonly string[] = DEFAULT_IGNORE_PATTERNS): boolean {
  return matchesPathOrBasename(relativePosixPath, ignorePatterns);
}
