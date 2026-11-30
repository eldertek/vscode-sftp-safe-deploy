import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';

export interface SnapshotFileEntry {
  index: number;
  relativePosixPath: string;
  remoteFilePath: string;
  existedBefore: boolean;
  sizeBytes: number;
  sha256: string | null;
  archiveBlobName: string | null;
}

export interface SnapshotManifest {
  version: 1;
  snapshotId: string;
  profileName: string;
  host: string;
  environment: 'dev' | 'staging' | 'production';
  createdAt: string;
  note: string;
  files: SnapshotFileEntry[];
  manifestHash: string;
}

export interface RollbackTransportTarget {
  putBuffer(remoteFilePath: string, content: Buffer): Promise<void>;
  deleteFile(remoteFilePath: string): Promise<void>;
}

export interface RollbackResult {
  snapshotId: string;
  restoredCount: number;
  deletedNewFilesCount: number;
  filesProcessed: string[];
}

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function computeManifestHash(manifestWithoutHash: Omit<SnapshotManifest, 'manifestHash'>): string {
  const canonical = JSON.stringify({
    version: manifestWithoutHash.version,
    snapshotId: manifestWithoutHash.snapshotId,
    profileName: manifestWithoutHash.profileName,
    host: manifestWithoutHash.host,
    environment: manifestWithoutHash.environment,
    createdAt: manifestWithoutHash.createdAt,
    note: manifestWithoutHash.note,
    files: manifestWithoutHash.files,
  });
  return sha256Hex(canonical);
}

/**
 * Manages pre-deployment snapshots and verified 1-click rollbacks.
 */
export class SnapshotManager {
  private readonly snapshotsRootDir: string;
  private readonly retentionLimit: number;

  constructor(workspaceRoot: string, retentionLimit = 20) {
    this.snapshotsRootDir = path.join(path.resolve(workspaceRoot), '.vscode', '.sftp-snapshots');
    this.retentionLimit = Math.max(1, Math.trunc(retentionLimit));
  }

  public getRootDirectory(): string {
    return this.snapshotsRootDir;
  }

  public async captureSnapshot(params: {
    profileName: string;
    host: string;
    environment: 'dev' | 'staging' | 'production';
    note?: string;
    targets: ReadonlyArray<{
      relativePosixPath: string;
      remoteFilePath: string;
      previousRemoteBytes: Buffer | null;
    }>;
  }): Promise<SnapshotManifest> {
    if (params.targets.length === 0) {
      throw new Error('Cannot capture an empty pre-deployment snapshot.');
    }

    const now = new Date();
    const stamp = now.toISOString().replace(/[-:.]/g, '').slice(0, 15);
    const suffix = crypto.randomBytes(4).toString('hex');
    const safeProfile = params.profileName.replace(/[^a-zA-Z0-9_-]/g, '_');
    const snapshotId = `${stamp}_${safeProfile}_${suffix}`;

    const snapDir = path.join(this.snapshotsRootDir, snapshotId);
    const blobsDir = path.join(snapDir, 'blobs');
    await fs.mkdir(blobsDir, { recursive: true });

    const fileEntries: SnapshotFileEntry[] = [];
    for (let idx = 0; idx < params.targets.length; idx++) {
      const item = params.targets[idx];
      if (item.previousRemoteBytes === null) {
        fileEntries.push({
          index: idx,
          relativePosixPath: item.relativePosixPath,
          remoteFilePath: item.remoteFilePath,
          existedBefore: false,
          sizeBytes: 0,
          sha256: null,
          archiveBlobName: null,
        });
      } else {
        const digest = sha256Hex(item.previousRemoteBytes);
        const blobName = `file_${String(idx).padStart(4, '0')}.bin`;
        await fs.writeFile(path.join(blobsDir, blobName), item.previousRemoteBytes);
        fileEntries.push({
          index: idx,
          relativePosixPath: item.relativePosixPath,
          remoteFilePath: item.remoteFilePath,
          existedBefore: true,
          sizeBytes: item.previousRemoteBytes.length,
          sha256: digest,
          archiveBlobName: blobName,
        });
      }
    }

    const baseManifest: Omit<SnapshotManifest, 'manifestHash'> = {
      version: 1,
      snapshotId,
      profileName: params.profileName,
      host: params.host,
      environment: params.environment,
      createdAt: now.toISOString(),
      note: params.note ?? `Pre-deploy snapshot (${params.targets.length} ${params.targets.length === 1 ? 'file' : 'files'})`,
      files: fileEntries,
    };

    const fullManifest: SnapshotManifest = {
      ...baseManifest,
      manifestHash: computeManifestHash(baseManifest),
    };

    await fs.writeFile(
      path.join(snapDir, 'manifest.json'),
      JSON.stringify(fullManifest, null, 2) + '\n',
      'utf8',
    );

    await this.pruneRetention(params.profileName);
    return fullManifest;
  }

  public async listSnapshots(profileName?: string): Promise<SnapshotManifest[]> {
    let entries: string[];
    try {
      entries = await fs.readdir(this.snapshotsRootDir);
    } catch {
      return [];
    }

    const manifests: SnapshotManifest[] = [];
    for (const dirName of entries) {
      const manifestPath = path.join(this.snapshotsRootDir, dirName, 'manifest.json');
      try {
        const raw = await fs.readFile(manifestPath, 'utf8');
        const parsed = JSON.parse(raw) as SnapshotManifest;
        if (parsed && parsed.version === 1 && (!profileName || parsed.profileName === profileName)) {
          manifests.push(parsed);
        }
      } catch {
        // Ignore incomplete or unrelated directories
      }
    }

    manifests.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return manifests;
  }

  public async loadVerifiedSnapshot(snapshotId: string): Promise<{
    manifest: SnapshotManifest;
    blobsByIndex: Map<number, Buffer>;
  }> {
    if (!/^[A-Za-z0-9_-]+$/.test(snapshotId)) {
      throw new Error(`Invalid snapshot identifier "${snapshotId}".`);
    }
    const snapDir = path.join(this.snapshotsRootDir, snapshotId);
    const manifestPath = path.join(snapDir, 'manifest.json');
    const raw = await fs.readFile(manifestPath, 'utf8');
    const manifest = JSON.parse(raw) as SnapshotManifest;

    const expectedHash = computeManifestHash({
      version: manifest.version,
      snapshotId: manifest.snapshotId,
      profileName: manifest.profileName,
      host: manifest.host,
      environment: manifest.environment,
      createdAt: manifest.createdAt,
      note: manifest.note,
      files: manifest.files,
    });

    if (expectedHash !== manifest.manifestHash) {
      throw new Error(`Snapshot "${snapshotId}" failed manifest SHA-256 integrity verification.`);
    }

    const blobsByIndex = new Map<number, Buffer>();
    for (const entry of manifest.files) {
      if (entry.existedBefore) {
        if (!entry.archiveBlobName || !entry.sha256) {
          throw new Error(`Snapshot "${snapshotId}" entry #${entry.index} is missing blob metadata.`);
        }
        if (!/^file_\d+\.bin$/.test(entry.archiveBlobName)) {
          throw new Error(`Snapshot "${snapshotId}" entry #${entry.index} has an invalid blob filename.`);
        }
        const blobPath = path.join(snapDir, 'blobs', entry.archiveBlobName);
        const content = await fs.readFile(blobPath);
        const actualSha = sha256Hex(content);
        if (actualSha !== entry.sha256 || content.length !== entry.sizeBytes) {
          throw new Error(
            `Snapshot "${snapshotId}" blob "${entry.archiveBlobName}" failed SHA-256 verification before rollback.`,
          );
        }
        blobsByIndex.set(entry.index, content);
      }
    }

    return { manifest, blobsByIndex };
  }

  /**
   * Verifies every archived blob hash first, then atomically restores pre-existing files
   * and deletes newly uploaded files that did not exist prior to deployment.
   */
  public async rollbackSnapshot(
    snapshotId: string,
    transport: RollbackTransportTarget,
  ): Promise<RollbackResult> {
    const { manifest, blobsByIndex } = await this.loadVerifiedSnapshot(snapshotId);

    let restoredCount = 0;
    let deletedNewFilesCount = 0;
    const filesProcessed: string[] = [];

    for (const entry of manifest.files) {
      if (entry.existedBefore) {
        const buf = blobsByIndex.get(entry.index);
        if (!buf) {
          throw new Error(`Verified blob missing in memory for entry #${entry.index}.`);
        }
        await transport.putBuffer(entry.remoteFilePath, buf);
        restoredCount += 1;
      } else {
        await transport.deleteFile(entry.remoteFilePath);
        deletedNewFilesCount += 1;
      }
      filesProcessed.push(entry.remoteFilePath);
    }

    return {
      snapshotId: manifest.snapshotId,
      restoredCount,
      deletedNewFilesCount,
      filesProcessed,
    };
  }

  private async pruneRetention(profileName: string): Promise<void> {
    const list = await this.listSnapshots(profileName);
    if (list.length <= this.retentionLimit) {
      return;
    }
    const stale = list.slice(this.retentionLimit);
    for (const item of stale) {
      const dir = path.join(this.snapshotsRootDir, item.snapshotId);
      await fs.rm(dir, { recursive: true, force: true });
    }
  }
}
