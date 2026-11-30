import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { isIgnoredPath, resolveRemoteTarget, SftpProfile } from './profiles';
import { SftpTransport, Ssh2SftpTransport } from './sftpTransport';
import { hasProFeature, LicenseVerificationResult } from '../pro/licenseVerifier';
import { DiffApprovalCallback, evaluateProdSafetyLock, ProdDiffSummary } from '../pro/prodSafetyLock';
import { RollbackResult, SnapshotManager, SnapshotManifest } from '../pro/snapshotManager';

export type DeployOutcomeStatus =
  | 'uploaded'
  | 'skipped_ignored'
  | 'skipped_identical'
  | 'blocked_license_required'
  | 'blocked_sensitive_file'
  | 'cancelled_by_user';

export interface UploadExecutionResult {
  status: DeployOutcomeStatus;
  relativePosixPath: string;
  remoteFilePath: string;
  snapshot?: SnapshotManifest;
  diff?: ProdDiffSummary;
  message: string;
}

export interface DownloadExecutionResult {
  relativePosixPath: string;
  remoteFilePath: string;
  bytesWritten: number;
}

export type TransportFactory = (profile: SftpProfile, license: LicenseVerificationResult) => SftpTransport;

export class SafeDeployEngine {
  private readonly workspaceRoot: string;
  private readonly snapshotManager: SnapshotManager;
  private readonly transportFactory: TransportFactory;

  constructor(options: {
    workspaceRoot: string;
    snapshotRetention?: number;
    transportFactory?: TransportFactory;
  }) {
    this.workspaceRoot = path.resolve(options.workspaceRoot);
    this.snapshotManager = new SnapshotManager(this.workspaceRoot, options.snapshotRetention ?? 20);
    this.transportFactory =
      options.transportFactory ?? ((profile, license) => new Ssh2SftpTransport(profile, license));
  }

  public getSnapshotManager(): SnapshotManager {
    return this.snapshotManager;
  }

  public async uploadFile(params: {
    profile: SftpProfile;
    license: LicenseVerificationResult;
    localFilePath: string;
    extraSensitivePatterns?: readonly string[];
    confirmDiff: DiffApprovalCallback;
  }): Promise<UploadExecutionResult> {
    const { profile, license, localFilePath, extraSensitivePatterns, confirmDiff } = params;
    const { relativePosixPath, remoteFilePath } = resolveRemoteTarget(
      profile,
      this.workspaceRoot,
      localFilePath,
    );

    if (isIgnoredPath(relativePosixPath, profile.ignore)) {
      return {
        status: 'skipped_ignored',
        relativePosixPath,
        remoteFilePath,
        message: `Skipped "${relativePosixPath}" (matched profile ignore pattern).`,
      };
    }

    const localContent = await fs.readFile(localFilePath);
    const transport = this.transportFactory(profile, license);
    await transport.connect();

    try {
      const needsPreRead =
        profile.production ||
        profile.environment === 'production' ||
        hasProFeature(license, 'snapshots_rollback');

      const remoteContent = needsPreRead
        ? await transport.readBufferOrNull(remoteFilePath)
        : null;

      const safety = await evaluateProdSafetyLock({
        profile,
        license,
        relativePosixPath,
        remoteFilePath,
        remoteContent,
        localContent,
        extraSensitivePatterns,
        confirmDiff,
      });

      if (safety.decision === 'blocked_license_required') {
        return {
          status: 'blocked_license_required',
          relativePosixPath,
          remoteFilePath,
          message: safety.reason,
        };
      }

      if (safety.decision === 'blocked_sensitive_file') {
        return {
          status: 'blocked_sensitive_file',
          relativePosixPath,
          remoteFilePath,
          message: safety.reason,
        };
      }

      if (safety.decision === 'skip_identical') {
        return {
          status: 'skipped_identical',
          relativePosixPath,
          remoteFilePath,
          diff: safety.diff,
          message: `"${relativePosixPath}" is already identical on "${profile.host}".`,
        };
      }

      if (safety.decision === 'rejected_by_user') {
        return {
          status: 'cancelled_by_user',
          relativePosixPath,
          remoteFilePath,
          diff: safety.diff,
          message: safety.reason,
        };
      }

      let capturedSnapshot: SnapshotManifest | undefined;
      if (hasProFeature(license, 'snapshots_rollback')) {
        capturedSnapshot = await this.snapshotManager.captureSnapshot({
          profileName: profile.name,
          host: profile.host,
          environment: profile.environment,
          note: `Before uploading ${relativePosixPath}`,
          targets: [
            {
              relativePosixPath,
              remoteFilePath,
              previousRemoteBytes: remoteContent,
            },
          ],
        });
      }

      await transport.putBuffer(remoteFilePath, localContent);

      return {
        status: 'uploaded',
        relativePosixPath,
        remoteFilePath,
        snapshot: capturedSnapshot,
        diff: safety.decision === 'approved' ? safety.diff : undefined,
        message: capturedSnapshot
          ? `Uploaded "${relativePosixPath}" -> "${remoteFilePath}" (snapshot ${capturedSnapshot.snapshotId}).`
          : `Uploaded "${relativePosixPath}" -> "${remoteFilePath}".`,
      };
    } finally {
      await transport.close();
    }
  }

  public async downloadFile(params: {
    profile: SftpProfile;
    license: LicenseVerificationResult;
    localFilePath: string;
  }): Promise<DownloadExecutionResult> {
    const { profile, license, localFilePath } = params;
    const { relativePosixPath, remoteFilePath } = resolveRemoteTarget(
      profile,
      this.workspaceRoot,
      localFilePath,
    );

    const transport = this.transportFactory(profile, license);
    await transport.connect();
    try {
      const remoteBytes = await transport.readBufferOrNull(remoteFilePath);
      if (remoteBytes === null) {
        throw new Error(`Remote file "${remoteFilePath}" does not exist on "${profile.host}".`);
      }
      await fs.mkdir(path.dirname(localFilePath), { recursive: true });
      await fs.writeFile(localFilePath, remoteBytes);
      return {
        relativePosixPath,
        remoteFilePath,
        bytesWritten: remoteBytes.length,
      };
    } finally {
      await transport.close();
    }
  }

  public async rollback(params: {
    profile: SftpProfile;
    license: LicenseVerificationResult;
    snapshotId: string;
  }): Promise<RollbackResult> {
    const { profile, license, snapshotId } = params;
    if (!hasProFeature(license, 'snapshots_rollback')) {
      throw new Error(
        '1-click snapshot rollback requires an Eclipse SFTP Safe Deploy Pro license (SFTP1.*).',
      );
    }

    const transport = this.transportFactory(profile, license);
    await transport.connect();
    try {
      return await this.snapshotManager.rollbackSnapshot(snapshotId, transport);
    } finally {
      await transport.close();
    }
  }
}
