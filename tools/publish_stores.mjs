#!/usr/bin/env node
/**
 * Official Store Packaging & Publishing Pipeline for SFTP Safe Deploy
 * Targets:
 *   1. Visual Studio Code Marketplace (https://marketplace.visualstudio.com) via `npx @vscode/vsce`
 *   2. Open VSX Registry (https://open-vsx.org - Cursor, Windsurf, VSCodium) via `npx ovsx`
 *
 * Usage:
 *   node tools/publish_stores.mjs --check          # Pre-flight validation + VSIX packaging + PAT check
 *   node tools/publish_stores.mjs --package-only   # Build + package VSIX via @vscode/vsce + SHA256SUMS
 *   node tools/publish_stores.mjs --publish        # Package + publish to VS Code Marketplace & Open VSX
 */

import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');

const VALID_VSCODE_CATEGORIES = new Set([
  'Programming Languages',
  'Snippets',
  'Linters',
  'Themes',
  'Debuggers',
  'Formatters',
  'Keymaps',
  'SCM Providers',
  'Other',
  'Extension Packs',
  'Language Packs',
  'Data Science',
  'Machine Learning',
  'Visualization',
  'Notebooks',
  'Education',
  'Testing',
]);

function parseDotEnvFile(filePath) {
  const out = {};
  if (!fs.existsSync(filePath)) {
    return out;
  }
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) {
      continue;
    }
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

function loadStoreTokens(customEnvPath) {
  const candidateFiles = [
    customEnvPath,
    path.join(ROOT, '.store-tokens.env'),
    'C:\\Workspace\\06_Entreprise\\Infrastructure\\Secrets\\.vscode-marketplace.env',
    'C:\\Workspace\\06_Entreprise\\Infrastructure\\Secrets\\.openvsx.env',
  ].filter(Boolean);

  const mergedFileEnv = {};
  for (const f of candidateFiles) {
    Object.assign(mergedFileEnv, parseDotEnvFile(f));
  }

  return {
    vscePat: (process.env.VSCE_PAT || mergedFileEnv.VSCE_PAT || '').trim(),
    ovsxPat: (process.env.OVSX_PAT || mergedFileEnv.OVSX_PAT || '').trim(),
  };
}

function readPngDimensions(pngPath) {
  const buf = fs.readFileSync(pngPath);
  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (buf.length < 24 || !buf.subarray(0, 8).equals(pngSig)) {
    throw new Error(`Invalid PNG header in ${pngPath}`);
  }
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function runCmd(cmd, args, extraEnv = {}) {
  const isWin = process.platform === 'win32';
  const bin = isWin ? 'cmd.exe' : cmd;
  const finalArgs = isWin ? ['/d', '/s', '/c', [cmd, ...args].map((a) => (a.includes(' ') ? `"${a}"` : a)).join(' ')] : args;
  const result = spawnSync(bin, finalArgs, {
    cwd: ROOT,
    stdio: 'inherit',
    env: { ...process.env, ...extraEnv },
  });
  if (result.status !== 0) {
    throw new Error(`Command failed (exit ${result.status ?? 1}): ${cmd} ${args.join(' ')}`);
  }
}

function validateManifestAndBrand(pkg) {
  const errors = [];
  if (!pkg.publisher || pkg.publisher !== 'eclipse-technology') {
    errors.push(`Expected publisher "eclipse-technology", found "${pkg.publisher}".`);
  }
  if (!pkg.name || pkg.name !== 'sftp-safe-deploy') {
    errors.push(`Expected extension name "sftp-safe-deploy", found "${pkg.name}".`);
  }
  if (!pkg.icon || !pkg.icon.endsWith('.png')) {
    errors.push('Primary icon in package.json must be a relative .png file (SVG is rejected by vsce).');
  } else {
    const iconAbs = path.join(ROOT, pkg.icon);
    if (!fs.existsSync(iconAbs)) {
      errors.push(`Icon file missing at ${pkg.icon}.`);
    } else {
      const dims = readPngDimensions(iconAbs);
      if (dims.width < 128 || dims.height < 128 || dims.width !== dims.height) {
        errors.push(`Icon ${pkg.icon} must be square >= 128x128 (got ${dims.width}x${dims.height}).`);
      }
    }
  }
  if (!pkg.galleryBanner || !pkg.galleryBanner.color || !pkg.galleryBanner.theme) {
    errors.push('package.json galleryBanner.color and galleryBanner.theme are required.');
  } else if (['#0a0e1a', '#4f6df5'].includes(String(pkg.galleryBanner.color).toLowerCase())) {
    errors.push(`galleryBanner.color (${pkg.galleryBanner.color}) must not clone the Eclipse showcase palette.`);
  }
  if (!Array.isArray(pkg.categories) || pkg.categories.length === 0) {
    errors.push('package.json categories must be a non-empty array.');
  } else {
    for (const cat of pkg.categories) {
      if (!VALID_VSCODE_CATEGORIES.has(cat)) {
        errors.push(`Unsupported VS Code Marketplace category: "${cat}".`);
      }
    }
  }
  if (!pkg.repository?.url || !pkg.repository.url.includes('eldertek/vscode-sftp-safe-deploy')) {
    errors.push('package.json repository.url must point to https://github.com/eldertek/vscode-sftp-safe-deploy.git');
  }

  for (const rel of ['package.json', 'README.md', 'CHANGELOG.md', 'STORE_SUBMISSION.md']) {
    const full = path.join(ROOT, rel);
    if (fs.existsSync(full)) {
      const txt = fs.readFileSync(full, 'utf8');
      if (txt.includes('\u2013') || txt.includes('\u2014')) {
        errors.push(`Forbidden dash (U+2013/U+2014) detected in ${rel}.`);
      }
    }
  }

  if (errors.length > 0) {
    throw new Error(`Manifest & Brand validation failed:\n- ${errors.join('\n- ')}`);
  }
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function main() {
  const argv = process.argv.slice(2);
  const modePublish = argv.includes('--publish');
  const modePackage = argv.includes('--package-only');
  const modeCheck = argv.includes('--check') || (!modePublish && !modePackage);
  const envFlagIdx = argv.indexOf('--env-file');
  const customEnvPath = envFlagIdx >= 0 ? argv[envFlagIdx + 1] : undefined;

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  validateManifestAndBrand(pkg);

  console.log(`[1/4] Manifest & Brand identity validated for ${pkg.publisher}.${pkg.name}@${pkg.version}`);
  runCmd('npm', ['run', 'typecheck']);
  runCmd('npm', ['run', 'build']);
  runCmd('npm', ['test']);

  fs.mkdirSync(DIST, { recursive: true });
  const vsixFileName = `eclipse-sftp-safe-deploy-${pkg.version}.vsix`;
  const vsixPath = path.join(DIST, vsixFileName);

  console.log(`[2/4] Packaging VSIX...`);
  if (modePackage || modePublish) {
    // First refresh deterministic source zip archive, then build official VSIX via @vscode/vsce
    runCmd('node', ['tools/package_release.mjs']);
    try {
      runCmd('npx', [
        '--yes',
        '@vscode/vsce',
        'package',
        '--no-dependencies',
        '--out',
        `dist/${vsixFileName}`,
      ]);
      const zipPath = path.join(DIST, `vscode-sftp-safe-deploy-${pkg.version}.zip`);
      const bundlePath = path.join(DIST, 'extension.js');
      const lines = [
        `${sha256File(vsixPath)}  ${vsixFileName}`,
        `${sha256File(zipPath)}  vscode-sftp-safe-deploy-${pkg.version}.zip`,
        `${sha256File(bundlePath)}  extension.js`,
      ];
      fs.writeFileSync(path.join(DIST, 'SHA256SUMS.txt'), lines.join('\n') + '\n', 'utf8');
    } catch (err) {
      console.warn(`@vscode/vsce fallback to deterministic packager: ${err.message}`);
    }
  } else {
    runCmd('node', ['tools/package_release.mjs']);
  }

  const vsixHash = sha256File(vsixPath);
  const vsixSize = fs.statSync(vsixPath).size;
  console.log(`[3/4] Verified ${vsixFileName} (${vsixSize} bytes, sha256=${vsixHash})`);

  const { vscePat, ovsxPat } = loadStoreTokens(customEnvPath);
  const summary = {
    extensionId: `${pkg.publisher}.${pkg.name}`,
    version: pkg.version,
    vsix: `dist/${vsixFileName}`,
    vsixBytes: vsixSize,
    vsixSha256: vsixHash,
    vscePatConfigured: Boolean(vscePat),
    ovsxPatConfigured: Boolean(ovsxPat),
    publishedVsCodeMarketplace: false,
    publishedOpenVsx: false,
  };

  if (modeCheck || modePackage) {
    console.log(`[4/4] Store readiness report:\n${JSON.stringify(summary, null, 2)}`);
    return;
  }

  if (!vscePat && !ovsxPat) {
    console.error(
      '[4/4] Publish aborted: neither VSCE_PAT nor OVSX_PAT is set in environment or Secrets vault. See STORE_SUBMISSION.md.',
    );
    process.exit(2);
  }

  if (vscePat) {
    console.log('[4/4] Publishing to Visual Studio Code Marketplace via @vscode/vsce...');
    runCmd('npx', ['--yes', '@vscode/vsce', 'publish', '--packagePath', `dist/${vsixFileName}`], {
      VSCE_PAT: vscePat,
    });
    summary.publishedVsCodeMarketplace = true;
  }

  if (ovsxPat) {
    console.log('[4/4] Publishing to Open VSX Registry via ovsx...');
    runCmd('npx', ['--yes', 'ovsx', 'publish', `dist/${vsixFileName}`], {
      OVSX_PAT: ovsxPat,
    });
    summary.publishedOpenVsx = true;
  }

  console.log(`Publish summary:\n${JSON.stringify(summary, null, 2)}`);
}

try {
  main();
} catch (err) {
  console.error(err.message || err);
  process.exit(1);
}
