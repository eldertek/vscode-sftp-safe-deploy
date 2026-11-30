import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { ParsedSftpConfig, parseSftpConfig, resolveRemoteTarget, SftpProfile } from './core/profiles';
import { SafeDeployEngine } from './core/deployEngine';
import { Ssh2SftpTransport } from './core/sftpTransport';
import {
  DEFAULT_PUBLIC_KEY_B64U,
  hasProFeature,
  LicenseVerificationResult,
  redactToken,
  verifySftpLicense,
} from './pro/licenseVerifier';
import { ProdDiffSummary } from './pro/prodSafetyLock';
import { SnapshotManifest } from './pro/snapshotManager';
import { readTeamVaultFile, writeTeamVaultFile } from './pro/teamVault';

const REMOTE_DIFF_SCHEME = 'eclipse-sftp-remote';

class RemoteDiffContentProvider implements vscode.TextDocumentContentProvider {
  private readonly contents = new Map<string, string>();
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  public readonly onDidChange = this.emitter.event;

  public setContent(uri: vscode.Uri, text: string): void {
    this.contents.set(uri.toString(), text);
    this.emitter.fire(uri);
  }

  public deleteContent(uri: vscode.Uri): void {
    this.contents.delete(uri.toString());
  }

  public provideTextDocumentContent(uri: vscode.Uri): string {
    return this.contents.get(uri.toString()) ?? '';
  }
}

class RemoteTargetsTreeProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly emitter = new vscode.EventEmitter<vscode.TreeItem | undefined | void>();
  public readonly onDidChangeTreeData = this.emitter.event;
  private getState: () => { profiles: SftpProfile[]; activeName: string; license: LicenseVerificationResult };

  constructor(
    getState: () => { profiles: SftpProfile[]; activeName: string; license: LicenseVerificationResult },
  ) {
    this.getState = getState;
  }

  public refresh(): void {
    this.emitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public getChildren(): vscode.ProviderResult<vscode.TreeItem[]> {
    const { profiles, activeName, license } = this.getState();
    if (profiles.length === 0) {
      const empty = new vscode.TreeItem('No .vscode/sftp.json configured yet');
      empty.command = {
        command: 'eclipseSftp.initConfig',
        title: 'Initialize SFTP Profile',
      };
      return [empty];
    }

    return profiles.map((p) => {
      const isActive = p.name === activeName;
      const badge = p.production ? '[PROD LOCK]' : `[${p.environment.toUpperCase()}]`;
      const jumpBadge = p.jumpHost && p.jumpHost.length > 0 ? ` via ${p.jumpHost.length} bastion` : '';
      const item = new vscode.TreeItem(
        `${isActive ? '* ' : ''}${p.name} ${badge}`,
        vscode.TreeItemCollapsibleState.None,
      );
      item.description = `${p.username}@${p.host}:${p.port}${p.remotePath}${jumpBadge}`;
      item.tooltip = `Profile: ${p.name} | Pro verified: ${license.valid ? 'Yes' : 'Free tier'}`;
      item.command = {
        command: 'eclipseSftp.switchProfile',
        title: 'Switch Profile',
      };
      return item;
    });
  }
}

class SnapshotsTreeProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly emitter = new vscode.EventEmitter<vscode.TreeItem | undefined | void>();
  public readonly onDidChangeTreeData = this.emitter.event;
  private readonly getEngine: () => SafeDeployEngine | null;

  constructor(getEngine: () => SafeDeployEngine | null) {
    this.getEngine = getEngine;
  }

  public refresh(): void {
    this.emitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(): Promise<vscode.TreeItem[]> {
    const engine = this.getEngine();
    if (!engine) {
      return [];
    }
    const list: SnapshotManifest[] = await engine.getSnapshotManager().listSnapshots();
    if (list.length === 0) {
      return [new vscode.TreeItem('No pre-deployment snapshots recorded yet')];
    }
    return list.map((snap) => {
      const item = new vscode.TreeItem(
        `${snap.profileName} (${snap.files.length} ${snap.files.length === 1 ? 'file' : 'files'})`,
        vscode.TreeItemCollapsibleState.None,
      );
      item.description = `${snap.createdAt.slice(0, 19).replace('T', ' ')} UTC`;
      item.tooltip = `${snap.snapshotId} - ${snap.note}`;
      return item;
    });
  }
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel('Eclipse SFTP Safe Deploy');
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 95);
  const diffProvider = new RemoteDiffContentProvider();

  let activeProfileName = 'default';
  let unlockedVaultProfiles: SftpProfile[] | null = null;

  const getWorkspaceRoot = (): string | null => {
    const folders = vscode.workspace.workspaceFolders;
    return folders && folders.length > 0 ? folders[0].uri.fsPath : null;
  };

  const getCurrentLicense = (): LicenseVerificationResult => {
    const cfg = vscode.workspace.getConfiguration('eclipseSftp');
    const token = cfg.get<string>('licenseKey', '').trim();
    const pubOverride = cfg.get<string>('publicKeyOverride', '').trim();
    return verifySftpLicense(token, pubOverride || DEFAULT_PUBLIC_KEY_B64U);
  };

  const loadWorkspaceProfiles = async (): Promise<ParsedSftpConfig | null> => {
    if (unlockedVaultProfiles && unlockedVaultProfiles.length > 0) {
      const def = unlockedVaultProfiles.some((p) => p.name === activeProfileName)
        ? activeProfileName
        : unlockedVaultProfiles[0].name;
      return { defaultProfile: def, profiles: unlockedVaultProfiles };
    }
    const root = getWorkspaceRoot();
    if (!root) {
      return null;
    }
    const configFile = path.join(root, '.vscode', 'sftp.json');
    try {
      const raw = await fs.readFile(configFile, 'utf8');
      return parseSftpConfig(raw);
    } catch {
      return null;
    }
  };

  const getEngine = (): SafeDeployEngine | null => {
    const root = getWorkspaceRoot();
    if (!root) {
      return null;
    }
    const retention = vscode.workspace.getConfiguration('eclipseSftp').get<number>('snapshotRetention', 20);
    return new SafeDeployEngine({ workspaceRoot: root, snapshotRetention: retention });
  };

  let cachedProfiles: SftpProfile[] = [];
  const targetsTree = new RemoteTargetsTreeProvider(() => ({
    profiles: cachedProfiles,
    activeName: activeProfileName,
    license: getCurrentLicense(),
  }));
  const snapshotsTree = new SnapshotsTreeProvider(getEngine);

  const refreshState = async (): Promise<void> => {
    const parsed = await loadWorkspaceProfiles();
    const license = getCurrentLicense();
    if (parsed) {
      cachedProfiles = parsed.profiles;
      if (!cachedProfiles.some((p) => p.name === activeProfileName)) {
        activeProfileName = parsed.defaultProfile;
      }
      const active = cachedProfiles.find((p) => p.name === activeProfileName) ?? cachedProfiles[0];
      const tierTag = license.valid ? 'PRO' : 'FREE';
      const lockTag = active.production ? '$(shield) PROD' : '$(cloud-upload)';
      statusBar.text = `${lockTag} SFTP: ${active.name} [${tierTag}]`;
      statusBar.tooltip = `Eclipse SFTP Safe Deploy - ${active.username}@${active.host}:${active.remotePath}`;
      statusBar.command = 'eclipseSftp.switchProfile';
      statusBar.show();
    } else {
      cachedProfiles = [];
      statusBar.text = '$(cloud-upload) SFTP: Configure';
      statusBar.command = 'eclipseSftp.initConfig';
      statusBar.show();
    }
    targetsTree.refresh();
    snapshotsTree.refresh();
  };

  const resolveActiveProfile = async (): Promise<SftpProfile | null> => {
    const parsed = await loadWorkspaceProfiles();
    if (!parsed || parsed.profiles.length === 0) {
      void vscode.window.showWarningMessage(
        'No SFTP profile found. Run "SFTP Safe Deploy: Initialize .vscode/sftp.json Profile" first.',
      );
      return null;
    }
    const found = parsed.profiles.find((p) => p.name === activeProfileName) ?? parsed.profiles[0];
    activeProfileName = found.name;
    return found;
  };

  const confirmProdDiffInEditor = async (
    diff: ProdDiffSummary,
    profile: SftpProfile,
    localUri: vscode.Uri,
    remoteBytes: Buffer | null,
  ): Promise<boolean> => {
    const previewUri = vscode.Uri.parse(
      `${REMOTE_DIFF_SCHEME}:${encodeURIComponent(diff.remoteFilePath)}?host=${encodeURIComponent(profile.host)}`,
    );
    const remoteText = remoteBytes && !diff.isBinary ? remoteBytes.toString('utf8') : '';
    diffProvider.setContent(previewUri, remoteText);

    try {
      if (!diff.isBinary) {
        await vscode.commands.executeCommand(
          'vscode.diff',
          previewUri,
          localUri,
          `PROD SAFETY LOCK: ${profile.host}:${diff.remoteFilePath} <-> Local`,
        );
      }
      const summary = diff.isNewRemoteFile
        ? `New file on production (+${diff.addedLines} lines)`
        : diff.isBinary
          ? 'Binary file changed'
          : `+${diff.addedLines} / -${diff.removedLines} lines`;

      const choice = await vscode.window.showWarningMessage(
        `Production Safety Lock: Push "${diff.relativePosixPath}" to ${profile.host} (${summary})?`,
        { modal: true },
        'Confirm Production Push',
      );
      return choice === 'Confirm Production Push';
    } finally {
      diffProvider.deleteContent(previewUri);
    }
  };

  const runUploadUri = async (targetUri?: vscode.Uri): Promise<void> => {
    const uri = targetUri ?? vscode.window.activeTextEditor?.document.uri;
    if (!uri || uri.scheme !== 'file') {
      void vscode.window.showWarningMessage('Select or focus a local workspace file to upload.');
      return;
    }
    const engine = getEngine();
    const profile = await resolveActiveProfile();
    if (!engine || !profile) {
      return;
    }

    const license = getCurrentLicense();
    const extraPatterns = vscode.workspace
      .getConfiguration('eclipseSftp')
      .get<string[]>('sensitivePatterns', []);

    try {
      const result = await engine.uploadFile({
        profile,
        license,
        localFilePath: uri.fsPath,
        extraSensitivePatterns: extraPatterns,
        confirmDiff: (diff, prof, remoteBytes) => confirmProdDiffInEditor(diff, prof, uri, remoteBytes),
      });

      output.appendLine(`[${new Date().toISOString()}] [${result.status}] ${result.message}`);
      if (result.status === 'uploaded') {
        snapshotsTree.refresh();
        void vscode.window.setStatusBarMessage(`SFTP Safe Deploy: ${result.message}`, 4500);
      } else if (result.status === 'blocked_license_required' || result.status === 'blocked_sensitive_file') {
        void vscode.window.showErrorMessage(result.message);
      } else if (result.status === 'cancelled_by_user') {
        void vscode.window.showInformationMessage(result.message);
      }
    } catch (err) {
      const msg = (err as Error).message;
      output.appendLine(`[ERROR] Upload failed: ${msg}`);
      void vscode.window.showErrorMessage(`SFTP upload failed: ${msg}`);
    }
  };

  context.subscriptions.push(
    output,
    statusBar,
    vscode.workspace.registerTextDocumentContentProvider(REMOTE_DIFF_SCHEME, diffProvider),
    vscode.window.registerTreeDataProvider('eclipseSftpExplorer', targetsTree),
    vscode.window.registerTreeDataProvider('eclipseSftpSnapshots', snapshotsTree),

    vscode.commands.registerCommand('eclipseSftp.initConfig', async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        void vscode.window.showErrorMessage('Open a workspace folder before initializing .vscode/sftp.json.');
        return;
      }
      const sftpJsonPath = path.join(root, '.vscode', 'sftp.json');
      await fs.mkdir(path.dirname(sftpJsonPath), { recursive: true });
      const template = {
        defaultProfile: 'staging',
        profiles: {
          staging: {
            protocol: 'sftp',
            host: 'staging.example.com',
            port: 22,
            username: 'deploy',
            privateKeyPath: '~/.ssh/id_ed25519',
            remotePath: '/var/www/staging',
            environment: 'staging',
            production: false,
            uploadOnSave: false,
          },
          production: {
            protocol: 'sftp',
            host: 'prod.example.com',
            port: 22,
            username: 'deploy',
            privateKeyPath: '~/.ssh/id_ed25519',
            remotePath: '/var/www/html',
            environment: 'production',
            production: true,
            uploadOnSave: false,
          },
        },
      };
      await fs.writeFile(sftpJsonPath, JSON.stringify(template, null, 2) + '\n', 'utf8');
      const doc = await vscode.workspace.openTextDocument(sftpJsonPath);
      await vscode.window.showTextDocument(doc);
      await refreshState();
    }),

    vscode.commands.registerCommand('eclipseSftp.switchProfile', async () => {
      const parsed = await loadWorkspaceProfiles();
      if (!parsed || parsed.profiles.length === 0) {
        void vscode.commands.executeCommand('eclipseSftp.initConfig');
        return;
      }
      const items = parsed.profiles.map((p) => ({
        label: p.name,
        description: `${p.username}@${p.host}:${p.remotePath}`,
        detail: p.production ? 'Production host (Prod Safety Lock active)' : `Environment: ${p.environment}`,
      }));
      const picked = await vscode.window.showQuickPick(items, {
        placeHolder: 'Select the active SFTP deployment profile',
      });
      if (picked) {
        activeProfileName = picked.label;
        await refreshState();
      }
    }),

    vscode.commands.registerCommand('eclipseSftp.uploadFile', (uri?: vscode.Uri) => runUploadUri(uri)),
    vscode.commands.registerCommand('eclipseSftp.uploadActiveFile', () => runUploadUri()),

    vscode.commands.registerCommand('eclipseSftp.downloadFile', async (uri?: vscode.Uri) => {
      const target = uri ?? vscode.window.activeTextEditor?.document.uri;
      if (!target || target.scheme !== 'file') {
        void vscode.window.showWarningMessage('Select a workspace file to download from the remote server.');
        return;
      }
      const engine = getEngine();
      const profile = await resolveActiveProfile();
      if (!engine || !profile) {
        return;
      }
      try {
        const res = await engine.downloadFile({
          profile,
          license: getCurrentLicense(),
          localFilePath: target.fsPath,
        });
        output.appendLine(`[DOWNLOAD] ${res.remoteFilePath} -> ${res.relativePosixPath} (${res.bytesWritten} B)`);
        void vscode.window.showInformationMessage(
          `Downloaded "${res.relativePosixPath}" (${res.bytesWritten} bytes) from ${profile.host}.`,
        );
      } catch (err) {
        void vscode.window.showErrorMessage(`SFTP download failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand('eclipseSftp.diffWithRemote', async (uri?: vscode.Uri) => {
      const target = uri ?? vscode.window.activeTextEditor?.document.uri;
      const root = getWorkspaceRoot();
      const profile = await resolveActiveProfile();
      if (!target || target.scheme !== 'file' || !root || !profile) {
        return;
      }
      const license = getCurrentLicense();
      try {
        const { remoteFilePath } = resolveRemoteTarget(profile, root, target.fsPath);
        const transport = new Ssh2SftpTransport(profile, license);
        await transport.connect();
        let remoteBytes: Buffer | null = null;
        try {
          remoteBytes = await transport.readBufferOrNull(remoteFilePath);
        } finally {
          await transport.close();
        }
        const previewUri = vscode.Uri.parse(
          `${REMOTE_DIFF_SCHEME}:${encodeURIComponent(remoteFilePath)}?host=${encodeURIComponent(profile.host)}`,
        );
        diffProvider.setContent(previewUri, remoteBytes ? remoteBytes.toString('utf8') : '');
        await vscode.commands.executeCommand(
          'vscode.diff',
          previewUri,
          target,
          `${profile.host}:${remoteFilePath} <-> Local`,
        );
      } catch (err) {
        void vscode.window.showErrorMessage(`Remote diff failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand('eclipseSftp.rollbackSnapshot', async () => {
      const engine = getEngine();
      const profile = await resolveActiveProfile();
      if (!engine || !profile) {
        return;
      }
      const license = getCurrentLicense();
      if (!hasProFeature(license, 'snapshots_rollback')) {
        void vscode.window.showErrorMessage(
          '1-click snapshot rollback requires an offline Pro license (SFTP1.*).',
        );
        return;
      }
      const list = await engine.getSnapshotManager().listSnapshots(profile.name);
      if (list.length === 0) {
        void vscode.window.showInformationMessage(`No snapshots found for profile "${profile.name}".`);
        return;
      }
      const picked = await vscode.window.showQuickPick(
        list.map((s) => ({
          label: s.snapshotId,
          description: `${s.createdAt} (${s.files.length} ${s.files.length === 1 ? 'file' : 'files'})`,
          detail: s.note,
        })),
        { placeHolder: `Select a pre-deployment snapshot to restore on ${profile.host}` },
      );
      if (!picked) {
        return;
      }
      try {
        const res = await engine.rollback({
          profile,
          license,
          snapshotId: picked.label,
        });
        output.appendLine(
          `[ROLLBACK] Restored ${res.restoredCount}, removed ${res.deletedNewFilesCount} new files from ${res.snapshotId}.`,
        );
        void vscode.window.showInformationMessage(
          `Rollback complete on ${profile.host} (${res.restoredCount} restored, ${res.deletedNewFilesCount} removed).`,
        );
      } catch (err) {
        void vscode.window.showErrorMessage(`Rollback failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand('eclipseSftp.encryptVault', async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        return;
      }
      const license = getCurrentLicense();
      if (!hasProFeature(license, 'team_vault')) {
        void vscode.window.showErrorMessage(
          'Team .sftp-vault AES-256-GCM encryption requires an offline Pro license (SFTP1.*).',
        );
        return;
      }
      const sftpPath = path.join(root, '.vscode', 'sftp.json');
      let rawJson: string;
      try {
        rawJson = await fs.readFile(sftpPath, 'utf8');
      } catch {
        void vscode.window.showErrorMessage('Cannot find .vscode/sftp.json to encrypt.');
        return;
      }
      const passphrase = await vscode.window.showInputBox({
        prompt: 'Enter a strong passphrase (>= 10 characters) to encrypt .sftp-vault with AES-256-GCM',
        password: true,
        ignoreFocusOut: true,
      });
      if (!passphrase) {
        return;
      }
      try {
        const parsedObj = JSON.parse(rawJson) as unknown;
        parseSftpConfig(parsedObj);
        const vaultPath = path.join(root, '.sftp-vault');
        await writeTeamVaultFile(vaultPath, parsedObj, passphrase, path.basename(root));
        void vscode.window.showInformationMessage(
          `Encrypted team profiles to ${vaultPath} (AES-256-GCM + scrypt). Safe to commit .sftp-vault to Git.`,
        );
      } catch (err) {
        void vscode.window.showErrorMessage(`Vault encryption failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand('eclipseSftp.unlockVault', async () => {
      const root = getWorkspaceRoot();
      if (!root) {
        return;
      }
      const license = getCurrentLicense();
      if (!hasProFeature(license, 'team_vault')) {
        void vscode.window.showErrorMessage(
          'Unlocking .sftp-vault requires an offline Pro license (SFTP1.*).',
        );
        return;
      }
      const passphrase = await vscode.window.showInputBox({
        prompt: 'Enter the team passphrase to unlock .sftp-vault in memory for this session',
        password: true,
        ignoreFocusOut: true,
      });
      if (!passphrase) {
        return;
      }
      try {
        const vaultPath = path.join(root, '.sftp-vault');
        const decrypted = await readTeamVaultFile(vaultPath, passphrase, path.basename(root));
        const parsed = parseSftpConfig(decrypted);
        unlockedVaultProfiles = parsed.profiles;
        activeProfileName = parsed.defaultProfile;
        await refreshState();
        void vscode.window.showInformationMessage(
          `Unlocked ${parsed.profiles.length} ${parsed.profiles.length === 1 ? 'profile' : 'profiles'} from .sftp-vault in memory.`,
        );
      } catch (err) {
        void vscode.window.showErrorMessage(`Vault unlock failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand('eclipseSftp.activateLicense', async () => {
      const input = await vscode.window.showInputBox({
        prompt: 'Paste your offline Eclipse SFTP Safe Deploy Pro key (SFTP1.<payload>.<signature>)',
        ignoreFocusOut: true,
      });
      if (!input) {
        return;
      }
      const pubOverride = vscode.workspace
        .getConfiguration('eclipseSftp')
        .get<string>('publicKeyOverride', '')
        .trim();
      const check = verifySftpLicense(input, pubOverride || DEFAULT_PUBLIC_KEY_B64U);
      if (!check.valid || !check.payload) {
        output.appendLine(`[LICENSE] Rejected ${redactToken(input)}: ${check.errorMessage}`);
        void vscode.window.showErrorMessage(`Invalid SFTP1 license key: ${check.errorMessage}`);
        return;
      }
      await vscode.workspace
        .getConfiguration('eclipseSftp')
        .update('licenseKey', input.trim(), vscode.ConfigurationTarget.Global);
      output.appendLine(`[LICENSE] Activated ${check.payload.lid || redactToken(input)} (${check.payload.plan})`);
      await refreshState();
      void vscode.window.showInformationMessage(
        `Eclipse SFTP Safe Deploy Pro activated offline (${check.payload.plan}, ${check.payload.seats} ${check.payload.seats === 1 ? 'seat' : 'seats'}).`,
      );
    }),

    vscode.commands.registerCommand('eclipseSftp.licenseStatus', () => {
      const check = getCurrentLicense();
      if (check.valid && check.payload) {
        void vscode.window.showInformationMessage(
          `Pro Active (${check.payload.plan}, ID ${check.payload.lid || 'verified'}, features: ${check.payload.features.join(', ')}).`,
        );
      } else {
        void vscode.window.showInformationMessage(
          `Free MIT Tier active (${check.status}). Get a 29 EUR lifetime offline key at https://eclipse-technology.eu/espace-client/`,
        );
      }
    }),

    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      const globalAuto = vscode.workspace.getConfiguration('eclipseSftp').get<boolean>('uploadOnSave', false);
      const parsed = await loadWorkspaceProfiles();
      if (!parsed) {
        return;
      }
      const active = parsed.profiles.find((p) => p.name === activeProfileName) ?? parsed.profiles[0];
      if (!globalAuto && !active.uploadOnSave) {
        return;
      }
      await runUploadUri(doc.uri);
    }),

    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('eclipseSftp')) {
        void refreshState();
      }
    }),
  );

  void refreshState();
}

export function deactivate(): void {
  // All disposables and ephemeral transports clean up automatically
}
