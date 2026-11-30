import * as fs from 'node:fs/promises';
import Module from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import { PassThrough } from 'node:stream';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  isIgnoredPath,
  parseSftpConfig,
  resolveRemoteTarget,
  SftpProfile,
} from '../src/core/profiles';
import { InMemorySftpTransport } from '../src/core/sftpTransport';
import { SafeDeployEngine } from '../src/core/deployEngine';
import {
  DEFAULT_PUBLIC_KEY_B64U,
  decodeBase64Url,
  generateEphemeralKeypairB64u,
  redactToken,
  signTestSftpToken,
  verifySftpLicense,
  verifySftpLicenseWebCrypto,
} from '../src/pro/licenseVerifier';
import {
  computeUnifiedDiff,
  evaluateProdSafetyLock,
  isSensitiveFileBlocked,
} from '../src/pro/prodSafetyLock';
import { establishJumpHostTunnel, SshClientLike } from '../src/pro/jumpHostTunnel';
import { SnapshotManager } from '../src/pro/snapshotManager';
import {
  decryptTeamVault,
  encryptTeamVault,
  readTeamVaultFile,
  writeTeamVaultFile,
} from '../src/pro/teamVault';

describe('Eclipse SFTP Safe Deploy - Core & Pro Suite', () => {
  let tempWorkspace = '';

  beforeEach(async () => {
    tempWorkspace = await fs.mkdtemp(path.join(os.tmpdir(), 'eclipse-sftp-test-'));
  });

  afterEach(async () => {
    if (tempWorkspace) {
      await fs.rm(tempWorkspace, { recursive: true, force: true });
    }
  });

  describe('1. Profile Parser & Path Traversal Guard (Free MIT)', () => {
    it('parses single profile, array of profiles, and shared profiles map cleanly', () => {
      const single = parseSftpConfig({
        host: 'sftp.example.eu',
        username: 'deploy',
        remotePath: '/var/www/app/',
      });
      expect(single.defaultProfile).toBe('default');
      expect(single.profiles).toHaveLength(1);
      expect(single.profiles[0].remotePath).toBe('/var/www/app');
      expect(single.profiles[0].port).toBe(22);
      expect(single.profiles[0].production).toBe(false);

      const multi = parseSftpConfig({
        defaultProfile: 'prod',
        username: 'ops',
        profiles: {
          staging: { host: 'staging.example.eu', remotePath: '/srv/staging', environment: 'staging' },
          prod: { host: 'prod.example.eu', remotePath: '/srv/prod', production: true },
        },
      });
      expect(multi.defaultProfile).toBe('prod');
      expect(multi.profiles).toHaveLength(2);
      const prod = multi.profiles.find((p) => p.name === 'prod')!;
      expect(prod.production).toBe(true);
      expect(prod.environment).toBe('production');
      expect(prod.username).toBe('ops');
    });

    it('resolves workspace paths accurately and blocks any path traversal outside workspace or remotePath', () => {
      const profile = parseSftpConfig({
        host: 'app.example.eu',
        username: 'deploy',
        remotePath: '/var/www/html',
      }).profiles[0];

      const validFile = path.join(tempWorkspace, 'public', 'assets', 'app.js');
      const target = resolveRemoteTarget(profile, tempWorkspace, validFile);
      expect(target.relativePosixPath).toBe('public/assets/app.js');
      expect(target.remoteFilePath).toBe('/var/www/html/public/assets/app.js');

      const outsideFile = path.resolve(tempWorkspace, '..', 'etc-passwd.txt');
      expect(() => resolveRemoteTarget(profile, tempWorkspace, outsideFile)).toThrow(/outside workspace root/i);
    });

    it('filters ignored paths (.git, node_modules, .sftp-vault)', () => {
      expect(isIgnoredPath('.git/config')).toBe(true);
      expect(isIgnoredPath('node_modules/ssh2/index.js')).toBe(true);
      expect(isIgnoredPath('.sftp-vault')).toBe(true);
      expect(isIgnoredPath('src/controllers/HomeController.php')).toBe(false);
    });
  });

  describe('2. Offline Ed25519 License Verifier (SFTP1.*)', () => {
    it('embeds the official 32-byte Eclipse production Ed25519 public key', () => {
      const raw = decodeBase64Url(DEFAULT_PUBLIC_KEY_B64U);
      expect(raw).not.toBeNull();
      expect(raw!.length).toBe(32);
    });

    it('verifies valid SFTP1 tokens synchronously (node:crypto) and asynchronously (WebCrypto SubtleCrypto)', async () => {
      const kp = generateEphemeralKeypairB64u();
      const token = signTestSftpToken(kp.privateSeedB64u, {
        email: 'ops@agency-client.eu',
        plan: 'pro_lifetime',
        seats: 5,
        lid: 'sftp_9f8e7d6c5b4a3210',
        product: 'sftp_safe_deploy',
      });

      expect(token.startsWith('SFTP1.')).toBe(true);
      const syncRes = verifySftpLicense(token, kp.publicKeyB64u);
      expect(syncRes.valid).toBe(true);
      expect(syncRes.status).toBe('valid');
      expect(syncRes.payload?.seats).toBe(5);
      expect(syncRes.payload?.lid).toBe('sftp_9f8e7d6c5b4a3210');
      expect(syncRes.payload?.features).toContain('prod_safety_lock');

      const asyncRes = await verifySftpLicenseWebCrypto(token, kp.publicKeyB64u);
      expect(asyncRes.valid).toBe(true);
      expect(asyncRes.payload).toEqual(syncRes.payload);
    });

    it('rejects wrong token prefixes (e.g. DFPRO1), tampered payloads, wrong public keys, and expired tokens', () => {
      const kp1 = generateEphemeralKeypairB64u();
      const kp2 = generateEphemeralKeypairB64u();
      const token = signTestSftpToken(kp1.privateSeedB64u, {
        email: 'buyer@example.com',
        expiresAt: '2026-01-01T00:00:00Z',
      });

      // Wrong public key
      const wrongKey = verifySftpLicense(token, kp2.publicKeyB64u, '2025-12-01T00:00:00Z');
      expect(wrongKey.valid).toBe(false);
      expect(wrongKey.status).toBe('invalid_signature');

      // Wrong prefix
      const dfproSwapped = token.replace(/^SFTP1\./, 'DFPRO1.');
      expect(verifySftpLicense(dfproSwapped, kp1.publicKeyB64u).status).toBe('malformed');

      // Tampered payload byte
      const segments = token.split('.');
      const mutatedChar = segments[1][0] === 'A' ? 'B' : 'A';
      const tampered = `${segments[0]}.${mutatedChar}${segments[1].slice(1)}.${segments[2]}`;
      expect(verifySftpLicense(tampered, kp1.publicKeyB64u).valid).toBe(false);

      // Expired check
      const expired = verifySftpLicense(token, kp1.publicKeyB64u, '2026-11-29T18:00:00Z');
      expect(expired.valid).toBe(false);
      expect(expired.status).toBe('expired');

      // Redaction never leaks full token
      expect(redactToken(token)).not.toContain(segments[1]);
    });
  });

  describe('3. Prod Safety Lock & Unified Diff Gate', () => {
    it('computes accurate unified line diffs and SHA-256 hashes', () => {
      const oldBuf = Buffer.from('line 1\nline 2\nline 3\n', 'utf8');
      const newBuf = Buffer.from('line 1\nline 2 updated\nline 3\nline 4\n', 'utf8');
      const diff = computeUnifiedDiff(oldBuf, newBuf, 'app/index.php', '/var/www/html/app/index.php');

      expect(diff.identical).toBe(false);
      expect(diff.isNewRemoteFile).toBe(false);
      expect(diff.removedLines).toBe(1);
      expect(diff.addedLines).toBe(2);
      expect(diff.unifiedPatch).toContain('-line 2');
      expect(diff.unifiedPatch).toContain('+line 2 updated');
      expect(diff.unifiedPatch).toContain('+line 4');
    });

    it('blocks sensitive secret files (.env, wp-config.php, *.pem) unless explicitly allowlisted', () => {
      expect(isSensitiveFileBlocked('.env')).toBe(true);
      expect(isSensitiveFileBlocked('config/.env.production')).toBe(true);
      expect(isSensitiveFileBlocked('public/wp-config.php')).toBe(true);
      expect(isSensitiveFileBlocked('certs/server.key')).toBe(true);
      expect(isSensitiveFileBlocked('public/wp-config.php', undefined, ['public/wp-config.php'])).toBe(false);
      expect(isSensitiveFileBlocked('src/App.tsx')).toBe(false);
    });

    it('blocks production uploads without Pro license, blocks .env, and enforces human diff approval', async () => {
      const prodProfile: SftpProfile = parseSftpConfig({
        name: 'prod',
        host: 'prod.client.fr',
        username: 'deploy',
        remotePath: '/var/www/prod',
        production: true,
      }).profiles[0];

      const kp = generateEphemeralKeypairB64u();
      const validLicense = verifySftpLicense(
        signTestSftpToken(kp.privateSeedB64u, { email: 'pro@client.fr' }),
        kp.publicKeyB64u,
      );
      const freeLicense = verifySftpLicense('', kp.publicKeyB64u);

      // 1. Blocked when unlicensed on production: true
      const noLic = await evaluateProdSafetyLock({
        profile: prodProfile,
        license: freeLicense,
        relativePosixPath: 'index.php',
        remoteFilePath: '/var/www/prod/index.php',
        remoteContent: Buffer.from('old'),
        localContent: Buffer.from('new'),
        confirmDiff: async () => true,
      });
      expect(noLic.decision).toBe('blocked_license_required');

      // 2. Blocked when pushing .env to production
      const envBlocked = await evaluateProdSafetyLock({
        profile: prodProfile,
        license: validLicense,
        relativePosixPath: '.env.production',
        remoteFilePath: '/var/www/prod/.env.production',
        remoteContent: null,
        localContent: Buffer.from('DB_PASS=secret'),
        confirmDiff: async () => true,
      });
      expect(envBlocked.decision).toBe('blocked_sensitive_file');

      // 3. Cancelled when user rejects diff modal
      const rejected = await evaluateProdSafetyLock({
        profile: prodProfile,
        license: validLicense,
        relativePosixPath: 'index.php',
        remoteFilePath: '/var/www/prod/index.php',
        remoteContent: Buffer.from('v1\n'),
        localContent: Buffer.from('v2\n'),
        confirmDiff: async (diff) => {
          expect(diff.addedLines).toBe(1);
          return false;
        },
      });
      expect(rejected.decision).toBe('rejected_by_user');
    });
  });

  describe('4. Pre-Deployment Snapshots & 1-Click Rollback (SafeDeployEngine E2E)', () => {
    it('captures pre-deploy snapshot before overwriting prod, rolls back 1-click, and deletes newly created files', async () => {
      const kp = generateEphemeralKeypairB64u();
      const proLicense = verifySftpLicense(
        signTestSftpToken(kp.privateSeedB64u, { email: 'lead@agency.eu' }),
        kp.publicKeyB64u,
      );

      const prodProfile = parseSftpConfig({
        name: 'prod-web',
        host: 'web1.eclipse.test',
        username: 'deploy',
        remotePath: '/srv/www',
        production: true,
      }).profiles[0];

      const memoryRemote = new InMemorySftpTransport({
        '/srv/www/index.html': '<h1>Stable v1</h1>\n',
      });

      const engine = new SafeDeployEngine({
        workspaceRoot: tempWorkspace,
        snapshotRetention: 5,
        transportFactory: () => memoryRemote,
      });

      const localIndex = path.join(tempWorkspace, 'index.html');
      await fs.writeFile(localIndex, '<h1>Broken v2</h1>\n', 'utf8');

      // Upload 1: overwrites existing /srv/www/index.html after diff approval
      const up1 = await engine.uploadFile({
        profile: prodProfile,
        license: proLicense,
        localFilePath: localIndex,
        confirmDiff: async (d) => !d.identical,
      });
      expect(up1.status).toBe('uploaded');
      expect(up1.snapshot).toBeDefined();
      expect((await memoryRemote.readBufferOrNull('/srv/www/index.html'))?.toString('utf8')).toBe(
        '<h1>Broken v2</h1>\n',
      );

      // Upload 2: creates brand-new file /srv/www/hotfix.js
      const localNew = path.join(tempWorkspace, 'hotfix.js');
      await fs.writeFile(localNew, 'console.log("oops");\n', 'utf8');
      const up2 = await engine.uploadFile({
        profile: prodProfile,
        license: proLicense,
        localFilePath: localNew,
        confirmDiff: async () => true,
      });
      expect(up2.status).toBe('uploaded');
      expect(await memoryRemote.readBufferOrNull('/srv/www/hotfix.js')).not.toBeNull();

      // Rollback Upload 2 -> deletes newly created hotfix.js
      const rb2 = await engine.rollback({
        profile: prodProfile,
        license: proLicense,
        snapshotId: up2.snapshot!.snapshotId,
      });
      expect(rb2.deletedNewFilesCount).toBe(1);
      expect(await memoryRemote.readBufferOrNull('/srv/www/hotfix.js')).toBeNull();

      // Rollback Upload 1 -> restores exact '<h1>Stable v1</h1>\n'
      const rb1 = await engine.rollback({
        profile: prodProfile,
        license: proLicense,
        snapshotId: up1.snapshot!.snapshotId,
      });
      expect(rb1.restoredCount).toBe(1);
      expect((await memoryRemote.readBufferOrNull('/srv/www/index.html'))?.toString('utf8')).toBe(
        '<h1>Stable v1</h1>\n',
      );
    });

    it('detects corrupted snapshot blobs via SHA-256 before touching remote host', async () => {
      const mgr = new SnapshotManager(tempWorkspace, 3);
      const snap = await mgr.captureSnapshot({
        profileName: 'prod',
        host: 'prod.example.com',
        environment: 'production',
        targets: [
          {
            relativePosixPath: 'api.php',
            remoteFilePath: '/srv/api.php',
            previousRemoteBytes: Buffer.from('<?php echo "ok";'),
          },
        ],
      });

      const blobPath = path.join(
        mgr.getRootDirectory(),
        snap.snapshotId,
        'blobs',
        snap.files[0].archiveBlobName!,
      );
      await fs.writeFile(blobPath, '<?php echo "corrupted";', 'utf8');

      const remote = new InMemorySftpTransport({ '/srv/api.php': '<?php echo "current";' });
      await expect(mgr.rollbackSnapshot(snap.snapshotId, remote)).rejects.toThrow(/SHA-256 verification/i);
      expect((await remote.readBufferOrNull('/srv/api.php'))?.toString('utf8')).toBe('<?php echo "current";');
    });
  });

  describe('5. SSH Jump Host / Bastion Multi-Hop Tunneling', () => {
    it('chains multi-hop Bastion forwardOut streams and tears down clients in reverse order', async () => {
      const events: string[] = [];

      const createMockClient = (label: string, shouldFailForward = false): SshClientLike => {
        const readyListeners: Array<() => void> = [];
        const errorListeners: Array<(err: Error) => void> = [];
        const client: SshClientLike = {
          on(event: 'ready' | 'error', cb: (() => void) | ((err: Error) => void)) {
            if (event === 'ready') {
              readyListeners.push(cb as () => void);
            } else {
              errorListeners.push(cb as (err: Error) => void);
            }
            return client;
          },
          connect(cfg) {
            events.push(`connect:${label}:${cfg.host}:${cfg.sock ? 'tunneled' : 'direct'}`);
            queueMicrotask(() => readyListeners.forEach((fn) => fn()));
          },
          forwardOut(_srcIp, _srcPort, dstHost, dstPort, cb) {
            events.push(`forwardOut:${label}->${dstHost}:${dstPort}`);
            if (shouldFailForward) {
              cb(new Error('ACL refused port 22'), undefined as unknown as PassThrough);
              return;
            }
            cb(undefined, new PassThrough());
          },
          end() {
            events.push(`end:${label}`);
            void errorListeners;
          },
        };
        return client;
      };

      let idx = 0;
      const handle = await establishJumpHostTunnel(
        [
          { host: 'bastion-edge.corp.eu', port: 2222, username: 'jump1' },
          { host: 'bastion-inner.corp.eu', port: 22, username: 'jump2' },
        ],
        { host: '10.20.30.40', port: 22 },
        () => createMockClient(`hop${++idx}`),
      );

      expect(handle.hopChainSummary).toBe(
        'jump1@bastion-edge.corp.eu:2222 -> jump2@bastion-inner.corp.eu:22 -> 10.20.30.40:22',
      );
      await handle.closeAll();

      expect(events).toEqual([
        'connect:hop1:bastion-edge.corp.eu:direct',
        'forwardOut:hop1->bastion-inner.corp.eu:22',
        'connect:hop2:bastion-inner.corp.eu:tunneled',
        'forwardOut:hop2->10.20.30.40:22',
        'end:hop2',
        'end:hop1',
      ]);

      // Partial failure cleans up hop1 automatically
      events.length = 0;
      idx = 0;
      await expect(
        establishJumpHostTunnel(
          [
            { host: 'bastion1', username: 'u1' },
            { host: 'bastion2', username: 'u2' },
          ],
          { host: '10.0.0.5', port: 22 },
          () => {
            idx += 1;
            return createMockClient(`failhop${idx}`, idx === 2);
          },
        ),
      ).rejects.toThrow(/ACL refused port 22/);
      expect(events).toContain('end:failhop2');
      expect(events).toContain('end:failhop1');
    });
  });

  describe('6. Team .sftp-vault AES-256-GCM Encryption', () => {
    it('encrypts/decrypts team credentials without plaintext leaks and rejects wrong passphrase, scope, or 1-bit tamper', async () => {
      const secretConfig = {
        defaultProfile: 'prod',
        profiles: {
          prod: {
            host: '10.10.0.12',
            username: 'root-deploy',
            password: 'UltraSecretSftpPassword!2026',
            remotePath: '/var/www/prod',
            production: true,
          },
        },
      };

      const vaultFile = path.join(tempWorkspace, '.sftp-vault');
      const env = await writeTeamVaultFile(vaultFile, secretConfig, 'CorrectHorseBatteryStaple!', 'agency-portal');
      const rawDisk = await fs.readFile(vaultFile, 'utf8');

      expect(rawDisk).not.toContain('UltraSecretSftpPassword!2026');
      expect(rawDisk).not.toContain('10.10.0.12');

      const unlocked = await readTeamVaultFile<typeof secretConfig>(
        vaultFile,
        'CorrectHorseBatteryStaple!',
        'agency-portal',
      );
      expect(unlocked).toEqual(secretConfig);

      // Wrong passphrase
      expect(() => decryptTeamVault(env, 'WrongPassphrase123!', 'agency-portal')).toThrow(/wrong passphrase/i);

      // Wrong workspace AAD scope
      expect(() => decryptTeamVault(env, 'CorrectHorseBatteryStaple!', 'other-repo')).toThrow(/scope mismatch/i);

      // Tampered authTag
      const rawTag = Buffer.from(env.authTagB64, 'base64');
      rawTag[0] ^= 0xff;
      const tamperedEnv = { ...env, authTagB64: rawTag.toString('base64') };
      expect(() => decryptTeamVault(tamperedEnv, 'CorrectHorseBatteryStaple!', 'agency-portal')).toThrow(
        /tampered ciphertext/i,
      );
      const memEnv = encryptTeamVault({ ping: 'pong' }, 'AnotherStrongPassphrase!', 'scope-a');
      expect(decryptTeamVault<{ ping: string }>(memEnv, 'AnotherStrongPassphrase!', 'scope-a').ping).toBe('pong');
    });
  });

  describe('7. Free Upload & Download Roundtrip + VS Code Bundle Activation', () => {
    it('uploads and downloads files cleanly on non-prod Free tier without requiring a Pro key', async () => {
      const devProfile = parseSftpConfig({
        name: 'dev',
        host: 'dev.local',
        username: 'dev',
        remotePath: '/home/dev/app',
        production: false,
      }).profiles[0];

      const transport = new InMemorySftpTransport();
      const engine = new SafeDeployEngine({
        workspaceRoot: tempWorkspace,
        transportFactory: () => transport,
      });

      const freeLic = verifySftpLicense('');
      const localCss = path.join(tempWorkspace, 'styles.css');
      await fs.writeFile(localCss, 'body { background: #0B3B2E; }\n', 'utf8');

      const up = await engine.uploadFile({
        profile: devProfile,
        license: freeLic,
        localFilePath: localCss,
        confirmDiff: async () => false,
      });
      expect(up.status).toBe('uploaded');
      expect(up.snapshot).toBeUndefined();

      await transport.putBuffer('/home/dev/app/remote-only.txt', Buffer.from('pulled from server', 'utf8'));
      const pulledPath = path.join(tempWorkspace, 'remote-only.txt');
      const dl = await engine.downloadFile({
        profile: devProfile,
        license: freeLic,
        localFilePath: pulledPath,
      });
      expect(dl.bytesWritten).toBe(18);
      expect(await fs.readFile(pulledPath, 'utf8')).toBe('pulled from server');
    });

    it('loads compiled dist/extension.js cleanly in a mocked VS Code host and registers all 11 commands', async () => {
      const rootDir = process.cwd();
      const pkg = JSON.parse(await fs.readFile(path.join(rootDir, 'package.json'), 'utf8')) as {
        contributes: { commands: Array<{ command: string }> };
      };
      expect(pkg.contributes.commands.length).toBe(11);

      for (const rel of [
        'package.json',
        'README.md',
        'CHANGELOG.md',
        'LICENSE',
        'STORE_SUBMISSION.md',
        'docs/BENCHMARK_ET_CHARTE_GRAPHIQUE.md',
        'tools/publish_stores.mjs',
      ]) {
        const text = await fs.readFile(path.join(rootDir, rel), 'utf8');
        expect(text.includes('\u2013')).toBe(false);
        expect(text.includes('\u2014')).toBe(false);
      }

      const registeredCommands: string[] = [];
      const mockVscode = {
        StatusBarAlignment: { Left: 1, Right: 2 },
        TreeItemCollapsibleState: { None: 0 },
        ConfigurationTarget: { Global: 1 },
        EventEmitter: class {
          public event = () => ({ dispose() {} });
          public fire() {}
        },
        TreeItem: class {
          public label: string;
          constructor(label: string) {
            this.label = label;
          }
        },
        Uri: {
          parse: (s: string) => ({ toString: () => s, scheme: s.split(':')[0], fsPath: s }),
        },
        window: {
          createOutputChannel: () => ({ appendLine() {}, dispose() {} }),
          createStatusBarItem: () => ({ show() {}, dispose() {}, text: '', tooltip: '', command: '' }),
          registerTreeDataProvider: () => ({ dispose() {} }),
          showWarningMessage: async () => undefined,
          showInformationMessage: async () => undefined,
          showErrorMessage: async () => undefined,
          setStatusBarMessage: () => ({ dispose() {} }),
        },
        workspace: {
          workspaceFolders: [],
          getConfiguration: () => ({
            get: (_k: string, def: unknown) => def,
            update: async () => undefined,
          }),
          registerTextDocumentContentProvider: () => ({ dispose() {} }),
          onDidSaveTextDocument: () => ({ dispose() {} }),
          onDidChangeConfiguration: () => ({ dispose() {} }),
        },
        commands: {
          registerCommand: (id: string) => {
            registeredCommands.push(id);
            return { dispose() {} };
          },
          executeCommand: async () => undefined,
        },
      };

      const modInternal = Module as unknown as {
        _load: (request: string, parent: unknown, isMain: boolean) => unknown;
      };
      const origLoad = modInternal._load;
      modInternal._load = function patchedLoad(request: string, parent: unknown, isMain: boolean) {
        if (request === 'vscode') {
          return mockVscode;
        }
        return origLoad.call(this, request, parent, isMain);
      };

      try {
        const bundlePath = path.join(rootDir, 'dist', 'extension.js');
        const ext = modInternal._load(bundlePath, null, false) as {
          activate: (ctx: { subscriptions: unknown[] }) => void;
          deactivate: () => void;
        };
        const subscriptions: unknown[] = [];
        ext.activate({ subscriptions });
        expect(registeredCommands.sort()).toEqual(
          pkg.contributes.commands.map((c) => c.command).sort(),
        );
        ext.deactivate();
      } finally {
        modInternal._load = origLoad;
      }
    });

    it('enforces standalone Bastion Pine brand identity, PNG dimensions, and Marketplace manifest rules', async () => {
      const rootDir = process.cwd();
      const pkg = JSON.parse(await fs.readFile(path.join(rootDir, 'package.json'), 'utf8')) as {
        displayName: string;
        icon: string;
        galleryBanner?: { color: string; theme: string };
        categories: string[];
        keywords: string[];
        repository?: { url: string };
      };

      expect(pkg.displayName).toBe('SFTP Safe Deploy');
      expect(pkg.icon).toBe('resources/icon.png');
      expect(pkg.galleryBanner).toEqual({ color: '#0B3B2E', theme: 'dark' });
      expect(pkg.categories).toEqual(['SCM Providers', 'Other']);
      expect(pkg.keywords.length).toBeLessThanOrEqual(10);
      expect(pkg.repository?.url).toBe('https://github.com/eldertek/vscode-sftp-safe-deploy.git');

      const checkPng = async (rel: string, expectedW: number, expectedH: number) => {
        const buf = await fs.readFile(path.join(rootDir, rel));
        expect(buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(true);
        expect(buf.readUInt32BE(16)).toBe(expectedW);
        expect(buf.readUInt32BE(20)).toBe(expectedH);
      };

      await checkPng('resources/icon.png', 256, 256);
      await checkPng('assets/app-store/icon-1200x1200.png', 1200, 1200);
      await checkPng('assets/web/logo-lockup.png', 1080, 280);
      await checkPng('assets/web/og-image.png', 1200, 630);
      await checkPng('assets/app-store/01-prod-safety-lock-workbench.png', 1600, 900);
    });
  });
});
