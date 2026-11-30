import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');

// Deterministic CRC-32 lookup table for ZIP archives
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Deterministic pure-Node ZIP builder (fixed DOS timestamp 2026-11-29 00:00:00, deflate level 9).
 */
function buildDeterministicZip(entries) {
  const sorted = [...entries].sort((a, b) => a.zipPath.localeCompare(b.zipPath));
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (11 << 5) | 29;

  for (const item of sorted) {
    const nameBytes = Buffer.from(item.zipPath.replace(/\\/g, '/'), 'utf8');
    const raw = Buffer.isBuffer(item.data) ? item.data : Buffer.from(item.data, 'utf8');
    const crc = crc32(raw);
    const deflated = zlib.deflateRawSync(raw, { level: 9 });
    const useDeflate = deflated.length < raw.length;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? deflated : raw;

    const localHeader = Buffer.alloc(30 + nameBytes.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(payload.length, 18);
    localHeader.writeUInt32LE(raw.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);
    nameBytes.copy(localHeader, 30);

    localChunks.push(localHeader, payload);

    const centralHeader = Buffer.alloc(46 + nameBytes.length);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(payload.length, 20);
    centralHeader.writeUInt32LE(raw.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    nameBytes.copy(centralHeader, 46);

    centralChunks.push(centralHeader);
    offset += localHeader.length + payload.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

function buildVsixManifestXml(pkg) {
  const bannerColor = pkg.galleryBanner?.color || '#0B3B2E';
  const bannerTheme = pkg.galleryBanner?.theme || 'dark';
  const repoUrl = (pkg.repository?.url || '').replace(/\.git$/, '');
  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${pkg.name}" Version="${pkg.version}" Publisher="${pkg.publisher}" />
    <DisplayName>${pkg.displayName}</DisplayName>
    <Description xml:space="preserve">${pkg.description}</Description>
    <Tags>${(pkg.keywords || []).join(',')}</Tags>
    <Categories>${(pkg.categories || []).join(',')}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Icon>extension/resources/icon.png</Icon>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="${pkg.engines.vscode}" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="${bannerColor}" />
      <Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="${bannerTheme}" />
      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${repoUrl}" />
      <Property Id="Microsoft.VisualStudio.Services.Links.Repository" Value="${repoUrl}" />
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/resources/icon.png" Addressable="true" />
  </Assets>
</PackageManifest>
`;
}

const CONTENT_TYPES_XML = `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".json" ContentType="application/json" />
  <Default Extension=".js" ContentType="application/javascript" />
  <Default Extension=".md" ContentType="text/markdown" />
  <Default Extension=".png" ContentType="image/png" />
  <Default Extension=".svg" ContentType="image/svg+xml" />
  <Default Extension=".vsixmanifest" ContentType="text/xml" />
  <Override PartName="/extension/LICENSE" ContentType="text/plain" />
  <Override PartName="/extension/NOTICE" ContentType="text/plain" />
</Types>
`;

async function main() {
  const pkg = JSON.parse(await fs.readFile(path.join(ROOT, 'package.json'), 'utf8'));
  const bundlePath = path.join(DIST, 'extension.js');
  await fs.access(bundlePath);

  const relFiles = [
    'package.json',
    'README.md',
    'CHANGELOG.md',
    'LICENSE',
    'NOTICE',
    'dist/extension.js',
    'resources/icon.png',
    'resources/activity-icon.svg',
    'schema/sftp.schema.json',
  ];

  const vsixEntries = [
    { zipPath: '[Content_Types].xml', data: CONTENT_TYPES_XML },
    { zipPath: 'extension.vsixmanifest', data: buildVsixManifestXml(pkg) },
  ];
  const zipEntries = [];

  for (const rel of relFiles) {
    const data = await fs.readFile(path.join(ROOT, rel));
    vsixEntries.push({ zipPath: `extension/${rel}`, data });
    zipEntries.push({ zipPath: `vscode-sftp-safe-deploy-${pkg.version}/${rel}`, data });
  }

  const vsixName = `eclipse-sftp-safe-deploy-${pkg.version}.vsix`;
  const zipName = `vscode-sftp-safe-deploy-${pkg.version}.zip`;
  const vsixBuf = buildDeterministicZip(vsixEntries);
  const zipBuf = buildDeterministicZip(zipEntries);

  await fs.writeFile(path.join(DIST, vsixName), vsixBuf);
  await fs.writeFile(path.join(DIST, zipName), zipBuf);

  const sums = [
    `${crypto.createHash('sha256').update(vsixBuf).digest('hex')}  ${vsixName}`,
    `${crypto.createHash('sha256').update(zipBuf).digest('hex')}  ${zipName}`,
    `${crypto.createHash('sha256').update(await fs.readFile(bundlePath)).digest('hex')}  extension.js`,
  ].join('\n') + '\n';

  await fs.writeFile(path.join(DIST, 'SHA256SUMS.txt'), sums, 'utf8');
  console.log(`Packaged ${vsixName} (${vsixBuf.length} B) and ${zipName} (${zipBuf.length} B).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
