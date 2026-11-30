import * as crypto from 'node:crypto';
import { DEFAULT_SENSITIVE_PATTERNS, matchesPathOrBasename, SftpProfile } from '../core/profiles';
import { hasProFeature, LicenseVerificationResult } from './licenseVerifier';

export interface ProdDiffSummary {
  relativePosixPath: string;
  remoteFilePath: string;
  isNewRemoteFile: boolean;
  isBinary: boolean;
  identical: boolean;
  addedLines: number;
  removedLines: number;
  sha256Before: string | null;
  sha256After: string;
  unifiedPatch: string;
}

export type ProdSafetyDecision =
  | { decision: 'allow_non_prod' }
  | { decision: 'blocked_license_required'; reason: string }
  | { decision: 'blocked_sensitive_file'; reason: string }
  | { decision: 'skip_identical'; diff: ProdDiffSummary }
  | { decision: 'rejected_by_user'; diff: ProdDiffSummary; reason: string }
  | { decision: 'approved'; diff: ProdDiffSummary };

export type DiffApprovalCallback = (
  diff: ProdDiffSummary,
  profile: SftpProfile,
  remoteContent: Buffer | null,
) => Promise<boolean>;

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function looksBinary(buf: Buffer): boolean {
  const checkLen = Math.min(buf.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function splitLines(text: string): string[] {
  if (text.length === 0) {
    return [];
  }
  const normalized = text.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

/**
 * Computes a clean Myers/LCS unified diff between existing remote bytes and candidate local bytes.
 */
export function computeUnifiedDiff(
  remoteContent: Buffer | null,
  localContent: Buffer,
  relativePosixPath: string,
  remoteFilePath: string,
): ProdDiffSummary {
  const shaAfter = sha256Hex(localContent);
  const shaBefore = remoteContent ? sha256Hex(remoteContent) : null;
  const isNewRemoteFile = remoteContent === null;

  if (remoteContent !== null && shaBefore === shaAfter && remoteContent.equals(localContent)) {
    return {
      relativePosixPath,
      remoteFilePath,
      isNewRemoteFile: false,
      isBinary: looksBinary(localContent),
      identical: true,
      addedLines: 0,
      removedLines: 0,
      sha256Before: shaBefore,
      sha256After: shaAfter,
      unifiedPatch: '',
    };
  }

  const binary = (remoteContent !== null && looksBinary(remoteContent)) || looksBinary(localContent);
  if (binary) {
    const beforeSize = remoteContent ? remoteContent.length : 0;
    return {
      relativePosixPath,
      remoteFilePath,
      isNewRemoteFile,
      isBinary: true,
      identical: false,
      addedLines: 0,
      removedLines: 0,
      sha256Before: shaBefore,
      sha256After: shaAfter,
      unifiedPatch: [
        `--- remote:${remoteFilePath} (${beforeSize} bytes)`,
        `+++ local:${relativePosixPath} (${localContent.length} bytes)`,
        `Binary files differ (before=${shaBefore ?? 'none'}, after=${shaAfter}).`,
      ].join('\n'),
    };
  }

  const oldLines = remoteContent ? splitLines(remoteContent.toString('utf8')) : [];
  const newLines = splitLines(localContent.toString('utf8'));

  // Guard huge files with line-by-line summary to stay O(N) when > 1500 lines
  if (oldLines.length * newLines.length > 2_250_000) {
    const oldSet = new Set(oldLines);
    const newSet = new Set(newLines);
    const added = newLines.filter((l) => !oldSet.has(l)).length;
    const removed = oldLines.filter((l) => !newSet.has(l)).length;
    return {
      relativePosixPath,
      remoteFilePath,
      isNewRemoteFile,
      isBinary: false,
      identical: false,
      addedLines: added,
      removedLines: removed,
      sha256Before: shaBefore,
      sha256After: shaAfter,
      unifiedPatch: [
        `--- remote:${remoteFilePath}`,
        `+++ local:${relativePosixPath}`,
        `@@ -1,${oldLines.length} +1,${newLines.length} @@`,
        `Large text file changed (+${added} / -${removed} distinct lines).`,
      ].join('\n'),
    };
  }

  const m = oldLines.length;
  const n = newLines.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const diffLines: string[] = [
    `--- remote:${remoteFilePath}`,
    `+++ local:${relativePosixPath}`,
    `@@ -${m === 0 ? 0 : 1},${m} +${n === 0 ? 0 : 1},${n} @@`,
  ];
  let addedLines = 0;
  let removedLines = 0;
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      diffLines.push(` ${oldLines[i]}`);
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diffLines.push(`-${oldLines[i]}`);
      removedLines += 1;
      i += 1;
    } else {
      diffLines.push(`+${newLines[j]}`);
      addedLines += 1;
      j += 1;
    }
  }
  while (i < m) {
    diffLines.push(`-${oldLines[i]}`);
    removedLines += 1;
    i += 1;
  }
  while (j < n) {
    diffLines.push(`+${newLines[j]}`);
    addedLines += 1;
    j += 1;
  }

  return {
    relativePosixPath,
    remoteFilePath,
    isNewRemoteFile,
    isBinary: false,
    identical: false,
    addedLines,
    removedLines,
    sha256Before: shaBefore,
    sha256After: shaAfter,
    unifiedPatch: diffLines.join('\n'),
  };
}

export function isSensitiveFileBlocked(
  relativePosixPath: string,
  sensitivePatterns: readonly string[] = DEFAULT_SENSITIVE_PATTERNS,
  allowedSensitiveFiles: readonly string[] = [],
): boolean {
  if (allowedSensitiveFiles.length > 0 && matchesPathOrBasename(relativePosixPath, allowedSensitiveFiles)) {
    return false;
  }
  return matchesPathOrBasename(relativePosixPath, sensitivePatterns);
}

/**
 * Enforces Prod Safety Lock before writing to any host flagged with production: true.
 */
export async function evaluateProdSafetyLock(params: {
  profile: SftpProfile;
  license: LicenseVerificationResult;
  relativePosixPath: string;
  remoteFilePath: string;
  remoteContent: Buffer | null;
  localContent: Buffer;
  extraSensitivePatterns?: readonly string[];
  confirmDiff: DiffApprovalCallback;
}): Promise<ProdSafetyDecision> {
  const {
    profile,
    license,
    relativePosixPath,
    remoteFilePath,
    remoteContent,
    localContent,
    extraSensitivePatterns,
    confirmDiff,
  } = params;

  if (!profile.production && profile.environment !== 'production') {
    return { decision: 'allow_non_prod' };
  }

  if (!hasProFeature(license, 'prod_safety_lock')) {
    return {
      decision: 'blocked_license_required',
      reason: `Host "${profile.host}" (${profile.name}) is marked production: true. Activate an Eclipse SFTP Safe Deploy Pro license (SFTP1.*) to unlock Prod Safety Lock diff verification.`,
    };
  }

  const combinedPatterns = Array.from(
    new Set([...profile.sensitivePatterns, ...(extraSensitivePatterns ?? [])]),
  );
  if (isSensitiveFileBlocked(relativePosixPath, combinedPatterns, profile.allowedSensitiveFiles)) {
    return {
      decision: 'blocked_sensitive_file',
      reason: `Prod Safety Lock blocked "${relativePosixPath}" on production host "${profile.host}" because it matches sensitive secret pattern protection.`,
    };
  }

  const diff = computeUnifiedDiff(remoteContent, localContent, relativePosixPath, remoteFilePath);
  if (diff.identical) {
    return { decision: 'skip_identical', diff };
  }

  const approved = await confirmDiff(diff, profile, remoteContent);
  if (!approved) {
    return {
      decision: 'rejected_by_user',
      diff,
      reason: `Production push of "${relativePosixPath}" to "${profile.host}" was cancelled during diff review.`,
    };
  }

  return { decision: 'approved', diff };
}
