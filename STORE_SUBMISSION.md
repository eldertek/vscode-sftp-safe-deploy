# Kit de Soumission Stores Officiels : SFTP Safe Deploy (`v0.1.0`)

**Identifiant d'extension canonique** : `eclipse-technology.sftp-safe-deploy`
**Nom d'affichage** : `SFTP Safe Deploy`
**Depot GitHub public** : `https://github.com/eldertek/vscode-sftp-safe-deploy`
**Release binaire verifiee** : `https://github.com/eldertek/vscode-sftp-safe-deploy/releases/tag/v0.1.0`
**Artefact VSIX universel** : `dist/eclipse-sftp-safe-deploy-0.1.0.vsix`
**Identite visuelle propre** : Bastion Pine `#0B3B2E` (`galleryBanner.theme: "dark"`) + Blanc `#FFFFFF` + Safety Gate Orange `#FB923C` (100 % distincte de la vitrine Eclipse).

---

## 1. Fiche Store prete a publier (VS Code Marketplace & Open VSX)

### 1.1 Metadonnees Manifest (`package.json`)
- **Publisher ID** : `eclipse-technology`
- **Extension ID** : `sftp-safe-deploy`
- **Version** : `0.1.0`
- **Engines** : `vscode ^1.85.0`, `node >=20.0.0`
- **Categories officielles VS Code** : `SCM Providers`, `Other`
- **Tags / Keywords (10 max)** : `sftp`, `ssh`, `deploy`, `sync`, `remote`, `bastion`, `jump-host`, `rollback`, `production-lock`, `vault`
- **Gallery Banner** : `color: "#0B3B2E"`, `theme: "dark"`
- **Icone embarquee** : `resources/icon.png` (`256x256` PNG plein bord a bord `#0B3B2E`)
- **Actifs haute definition** :
  - `assets/app-store/icon-1200x1200.png` (`1200x1200` PNG)
  - `assets/web/logo-lockup.png` (lockup horizontal officiel)
  - `assets/web/og-image.png` (`1200x630` PNG Open Graph)
  - `assets/web/logo-mark.png` (`128x128` PNG) & `assets/web/favicon.png` (`32x32` PNG)

### 1.2 Resume court (Marketplace Short Description - <= 200 car. recommande)
> Fast, zero-telemetry SFTP/SSH workspace sync with offline Pro safety gates (Prod Safety Lock diff approval, SHA-256 pre-deploy snapshots & 1-click rollback, SSH Bastion/Jump Host, and AES-256-GCM team .sftp-vault).

### 1.3 Politique de confidentialite, Securite & Modele Freemium (Transparence Store)
- **Zero Telemetrie** : Aucune collecte de donnees, aucun tracker, aucun appel HTTP externe. Les seules connexions TCP ouvertes sont les connexions SSH/SFTP explicitement demandees par l'utilisateur vers ses propres serveurs.
- **Modele Open Core transparent** :
  - **Gratuit (MIT)** : synchronisation `.vscode/sftp.json` multi-profils, upload/download SFTP `ssh2`, `uploadOnSave`, diff distant `vscode.diff`, explorateur dans la barre d'activite.
  - **Pro (`29 EUR` achat unique a vie, 100 % hors ligne)** : jeton signe `Ed25519` (`SFTP1.<payload>.<signature>`) verifie localement sans serveur de licence, debloquant `Prod Safety Lock`, `Pre-Deployment Snapshots & 1-Click Rollback`, `SSH Jump Host / Bastion` et `.sftp-vault` (`AES-256-GCM`).
- **Support & Portail Client** :
  - Portail licences : `https://eclipse-technology.eu/espace-client/`
  - Tickets publics : `https://github.com/eldertek/vscode-sftp-safe-deploy/issues`
  - Contact support direct : `mailto:andre.lauret@eclipse-technology.eu`

---

## 2. Procedure exacte de creation des jetons (`VSCE_PAT` & `OVSX_PAT`) et publication 1-commande

### 2.1 Cible A : Visual Studio Code Marketplace (`marketplace.visualstudio.com`)
1. **Creer le Personal Access Token Azure DevOps (`VSCE_PAT`)** :
   - Ouvrir `https://dev.azure.com/` avec le compte Microsoft/GitHub lie a Eclipse Technology (`me@andrelauret.com` / `andre.lauret@eclipse-technology.eu`).
   - Cliquer sur **User settings** (icone engrenage/profil en haut a droite) -> **Personal access tokens** -> **+ New Token**.
   - **Name** : `vsce-eclipse-technology-publish`
   - **Organization** : **All accessible organizations** (requis impérativement par l'API Marketplace Microsoft, un scope restreint a une seule organisation renvoie `TF400813`).
   - **Scopes** : choisir **Custom defined** -> cocher **Marketplace -> Manage** (`vso.gallery_manage`).
   - Copier le jeton dans `C:\Workspace\06_Entreprise\Infrastructure\Secrets\.vscode-marketplace.env` sous la forme `VSCE_PAT=<votre_jeton>`.
2. **Verifier/creer le Publisher ID `eclipse-technology`** (une seule fois) :
   - Ouvrir `https://marketplace.visualstudio.com/manage/createpublisher?managePageRedirect=true`
   - **ID** : `eclipse-technology` · **Name** : `Eclipse Technology`

### 2.2 Cible B : Open VSX Registry (`open-vsx.org` - Cursor, Windsurf, VSCodium)
1. **Creer le jeton Open VSX (`OVSX_PAT`)** :
   - Se connecter sur `https://open-vsx.org/` via le compte GitHub `@eldertek`.
   - Dans `https://open-vsx.org/user-settings/profile`, lier le compte Eclipse.org et signer l'**Eclipse Open VSX Publisher Agreement** (requis une seule fois pour publier).
   - Ouvrir `https://open-vsx.org/user-settings/tokens` -> **Generate New Token** (`ovsx-eclipse-technology`).
   - Ajouter `OVSX_PAT=<votre_jeton>` dans `C:\Workspace\06_Entreprise\Infrastructure\Secrets\.vscode-marketplace.env`.
2. **Creer le namespace `eclipse-technology`** (une seule fois) :
   ```powershell
   npx --yes ovsx create-namespace eclipse-technology -p $env:OVSX_PAT
   ```

### 2.3 Publication simultanee automatisee (`tools/publish_stores.mjs`)
Des que `VSCE_PAT` et/ou `OVSX_PAT` sont presents dans `C:\Workspace\06_Entreprise\Infrastructure\Secrets\.vscode-marketplace.env` (ou en variables d'environnement) :
```powershell
# Verification pre-vol sans publication :
node tools/publish_stores.mjs --check

# Packaging VSIX officiel via @vscode/vsce + publication sur les 2 Stores :
node tools/publish_stores.mjs --publish
```
URLs publiques une fois publie :
- **VS Code Marketplace** : `https://marketplace.visualstudio.com/items?itemName=eclipse-technology.sftp-safe-deploy`
- **Open VSX Registry** : `https://open-vsx.org/extension/eclipse-technology/sftp-safe-deploy`

---

## 3. Workflow GitHub Actions pret pour releases futures

Toute nouvelle version taguee `vX.Y.Z` peut executer automatiquement :
1. `npm ci && npm run typecheck && npm test && npm run build`
2. `node tools/publish_stores.mjs --publish` (alimente par les secrets GitHub Repository `VSCE_PAT` et `OVSX_PAT`)
3. Attachement de `dist/eclipse-sftp-safe-deploy-X.Y.Z.vsix`, `dist/vscode-sftp-safe-deploy-X.Y.Z.zip` et `dist/SHA256SUMS.txt` a la GitHub Release.
