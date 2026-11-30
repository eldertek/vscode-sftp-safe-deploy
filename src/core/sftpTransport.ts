import * as fs from 'node:fs';
import * as path from 'node:path';
import { Client as Ssh2Client, ConnectConfig, SFTPWrapper } from 'ssh2';
import { SftpProfile } from './profiles';
import { hasProFeature, LicenseVerificationResult } from '../pro/licenseVerifier';
import { establishJumpHostTunnel, JumpHostTunnelHandle } from '../pro/jumpHostTunnel';

export interface RemoteDirectoryItem {
  name: string;
  remotePath: string;
  isDirectory: boolean;
  sizeBytes: number;
  mtimeMs: number;
}

export interface SftpTransport {
  connect(): Promise<void>;
  readBufferOrNull(remoteFilePath: string): Promise<Buffer | null>;
  putBuffer(remoteFilePath: string, content: Buffer): Promise<void>;
  deleteFile(remoteFilePath: string): Promise<void>;
  listDirectory(remoteDirPath: string): Promise<RemoteDirectoryItem[]>;
  close(): Promise<void>;
}

/**
 * Deterministic in-memory SFTP transport used for fast automated testing and dry-run verification.
 */
export class InMemorySftpTransport implements SftpTransport {
  private readonly files = new Map<string, { content: Buffer; mtimeMs: number }>();
  public connected = false;
  public closed = false;

  constructor(initialFiles?: Record<string, Buffer | string>) {
    if (initialFiles) {
      for (const [remotePath, val] of Object.entries(initialFiles)) {
        const clean = path.posix.normalize(remotePath);
        this.files.set(clean, {
          content: typeof val === 'string' ? Buffer.from(val, 'utf8') : Buffer.from(val),
          mtimeMs: Date.now(),
        });
      }
    }
  }

  public async connect(): Promise<void> {
    this.connected = true;
    this.closed = false;
  }

  public async readBufferOrNull(remoteFilePath: string): Promise<Buffer | null> {
    const clean = path.posix.normalize(remoteFilePath);
    const hit = this.files.get(clean);
    return hit ? Buffer.from(hit.content) : null;
  }

  public async putBuffer(remoteFilePath: string, content: Buffer): Promise<void> {
    const clean = path.posix.normalize(remoteFilePath);
    this.files.set(clean, {
      content: Buffer.from(content),
      mtimeMs: Date.now(),
    });
  }

  public async deleteFile(remoteFilePath: string): Promise<void> {
    const clean = path.posix.normalize(remoteFilePath);
    this.files.delete(clean);
  }

  public async listDirectory(remoteDirPath: string): Promise<RemoteDirectoryItem[]> {
    const cleanDir = path.posix.normalize(remoteDirPath).replace(/\/+$/, '') || '/';
    const prefix = cleanDir === '/' ? '/' : `${cleanDir}/`;
    const items = new Map<string, RemoteDirectoryItem>();

    for (const [filePath, meta] of this.files.entries()) {
      if (!filePath.startsWith(prefix)) {
        continue;
      }
      const rest = filePath.slice(prefix.length);
      if (!rest) {
        continue;
      }
      const slashIdx = rest.indexOf('/');
      if (slashIdx === -1) {
        items.set(rest, {
          name: rest,
          remotePath: filePath,
          isDirectory: false,
          sizeBytes: meta.content.length,
          mtimeMs: meta.mtimeMs,
        });
      } else {
        const dirName = rest.slice(0, slashIdx);
        const childDirPath = cleanDir === '/' ? `/${dirName}` : `${cleanDir}/${dirName}`;
        if (!items.has(dirName)) {
          items.set(dirName, {
            name: dirName,
            remotePath: childDirPath,
            isDirectory: true,
            sizeBytes: 0,
            mtimeMs: meta.mtimeMs,
          });
        }
      }
    }

    return Array.from(items.values()).sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) {
        return a.isDirectory ? -1 : 1;
      }
      return a.name.localeCompare(b.name);
    });
  }

  public async close(): Promise<void> {
    this.closed = true;
    this.connected = false;
  }
}

/**
 * Production SSH2/SFTP transport supporting password, Ed25519/RSA private keys, SSH agent,
 * and Pro SSH Bastion / Jump Host tunneling.
 */
export class Ssh2SftpTransport implements SftpTransport {
  private readonly profile: SftpProfile;
  private readonly license: LicenseVerificationResult;
  private client: Ssh2Client | null = null;
  private sftp: SFTPWrapper | null = null;
  private tunnelHandle: JumpHostTunnelHandle | null = null;

  constructor(profile: SftpProfile, license: LicenseVerificationResult) {
    this.profile = profile;
    this.license = license;
  }

  public async connect(): Promise<void> {
    if (this.sftp) {
      return;
    }

    if (this.profile.jumpHost && this.profile.jumpHost.length > 0) {
      if (!hasProFeature(this.license, 'jump_host')) {
        throw new Error(
          `Profile "${this.profile.name}" configures an SSH Jump Host / Bastion. Activate an Eclipse SFTP Safe Deploy Pro license (SFTP1.*) to enable Bastion tunneling.`,
        );
      }
      this.tunnelHandle = await establishJumpHostTunnel(this.profile.jumpHost, {
        host: this.profile.host,
        port: this.profile.port,
      });
    }

    const sshConfig: ConnectConfig = {
      host: this.profile.host,
      port: this.profile.port,
      username: this.profile.username,
      readyTimeout: this.profile.connectTimeoutMs,
    };
    if (this.profile.password !== undefined) {
      sshConfig.password = this.profile.password;
    }
    if (this.profile.privateKeyPem) {
      sshConfig.privateKey = this.profile.privateKeyPem;
    } else if (this.profile.privateKeyPath) {
      sshConfig.privateKey = fs.readFileSync(this.profile.privateKeyPath);
    }
    if (this.profile.passphrase !== undefined) {
      sshConfig.passphrase = this.profile.passphrase;
    }
    if (this.profile.agent) {
      sshConfig.agent = this.profile.agent;
    }
    if (this.tunnelHandle) {
      sshConfig.sock = this.tunnelHandle.stream;
    }

    const client = new Ssh2Client();
    this.client = client;

    try {
      await new Promise<void>((resolve, reject) => {
        let done = false;
        client.on('ready', () => {
          if (!done) {
            done = true;
            resolve();
          }
        });
        client.on('error', (err) => {
          if (!done) {
            done = true;
            reject(err);
          }
        });
        client.connect(sshConfig);
      });

      this.sftp = await new Promise<SFTPWrapper>((resolve, reject) => {
        client.sftp((err, sftpStream) => {
          if (err || !sftpStream) {
            reject(err ?? new Error('Unable to open SFTP subsystem.'));
            return;
          }
          resolve(sftpStream);
        });
      });
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  public async readBufferOrNull(remoteFilePath: string): Promise<Buffer | null> {
    const sftp = this.requireSftp();
    return new Promise<Buffer | null>((resolve, reject) => {
      sftp.readFile(remoteFilePath, (err, data) => {
        if (err) {
          const code = (err as { code?: unknown }).code;
          if (code === 2 || code === 'ENOENT') {
            resolve(null);
            return;
          }
          reject(err);
          return;
        }
        resolve(Buffer.from(data));
      });
    });
  }

  public async putBuffer(remoteFilePath: string, content: Buffer): Promise<void> {
    const sftp = this.requireSftp();
    const parentDir = path.posix.dirname(remoteFilePath);
    await this.ensureRemoteDirectory(parentDir);
    await new Promise<void>((resolve, reject) => {
      sftp.writeFile(remoteFilePath, content, (err) => {
        if (err) {
          reject(err);
          return;
        }
        resolve();
      });
    });
  }

  public async deleteFile(remoteFilePath: string): Promise<void> {
    const sftp = this.requireSftp();
    await new Promise<void>((resolve, reject) => {
      sftp.unlink(remoteFilePath, (err) => {
        if (err) {
          const code = (err as { code?: unknown }).code;
          if (code === 2 || code === 'ENOENT') {
            resolve();
            return;
          }
          reject(err);
          return;
        }
        resolve();
      });
    });
  }

  public async listDirectory(remoteDirPath: string): Promise<RemoteDirectoryItem[]> {
    const sftp = this.requireSftp();
    const cleanDir = path.posix.normalize(remoteDirPath).replace(/\/+$/, '') || '/';
    return new Promise<RemoteDirectoryItem[]>((resolve, reject) => {
      sftp.readdir(cleanDir, (err, list) => {
        if (err) {
          reject(err);
          return;
        }
        const items = list.map((entry) => {
          const mode = entry.attrs?.mode ?? 0;
          const isDir = (mode & 0o170000) === 0o040000;
          return {
            name: entry.filename,
            remotePath: cleanDir === '/' ? `/${entry.filename}` : `${cleanDir}/${entry.filename}`,
            isDirectory: isDir,
            sizeBytes: entry.attrs?.size ?? 0,
            mtimeMs: (entry.attrs?.mtime ?? 0) * 1000,
          };
        });
        items.sort((a, b) => (a.isDirectory !== b.isDirectory ? (a.isDirectory ? -1 : 1) : a.name.localeCompare(b.name)));
        resolve(items);
      });
    });
  }

  public async close(): Promise<void> {
    if (this.sftp) {
      try {
        this.sftp.end();
      } catch {
        // Ignore teardown error
      }
      this.sftp = null;
    }
    if (this.client) {
      try {
        this.client.end();
      } catch {
        // Ignore teardown error
      }
      this.client = null;
    }
    if (this.tunnelHandle) {
      await this.tunnelHandle.closeAll();
      this.tunnelHandle = null;
    }
  }

  private requireSftp(): SFTPWrapper {
    if (!this.sftp) {
      throw new Error('SFTP transport is not connected. Call connect() first.');
    }
    return this.sftp;
  }

  private async ensureRemoteDirectory(remoteDir: string): Promise<void> {
    const normalized = path.posix.normalize(remoteDir);
    if (normalized === '/' || normalized === '.') {
      return;
    }
    const sftp = this.requireSftp();
    const parts = normalized.split('/').filter(Boolean);
    let current = '';
    for (const seg of parts) {
      current += `/${seg}`;
      const exists = await new Promise<boolean>((resolve) => {
        sftp.stat(current, (err) => resolve(!err));
      });
      if (!exists) {
        await new Promise<void>((resolve, reject) => {
          sftp.mkdir(current, (err) => {
            if (err) {
              // Tolerate concurrent creation
              sftp.stat(current, (statErr) => (statErr ? reject(err) : resolve()));
              return;
            }
            resolve();
          });
        });
      }
    }
  }
}
