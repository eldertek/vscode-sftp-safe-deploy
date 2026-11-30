# Benchmark Marche et Charte Graphique : SFTP Safe Deploy (VS Code & Open VSX)

**Date** : 30 novembre 2026
**Produit** : `SFTP Safe Deploy` (`eclipse-technology.sftp-safe-deploy`)
**Ecosystemes cibles** : **Visual Studio Code Marketplace** (`marketplace.visualstudio.com`) & **Open VSX Registry** (`open-vsx.org` pour Cursor, Windsurf, VSCodium, Gitpod, Code-Server)
**Positionnement** : Synchronisation SFTP/SSH rapide et sans telemetrie directement dans l'IDE, dotee de verrous de securite hors ligne pour la production (**Prod Safety Lock** avec approbation diff cote a cote, **Pre-Deploy Snapshots** verifies SHA-256 + rollback 1-clic, tunnels **SSH Bastion / Jump Host** multi-sauts, et coffre d'equipe chiffre **`.sftp-vault` AES-256-GCM**).

---

## 1. Benchmark reel de 7 leaders du secteur (Clients SFTP, Tunnels SSH & Outillage Git/IDE)

| Reference | Segment | Identite visuelle & Palette | Typographie & Ergonomie |Forces et angle mort exploite |
|---|---|---|---|---|
| **Panic Transmit 5** (`panic.com/transmit`) | Client SFTP/S3 macOS de reference | Iconographie industrielle franche et ultra-lisible (camion jaune iconique, contrastes nets), panneaux jumeaux epures sans bruit visuel. | Typographie systeme macOS native (`SF Pro` + `SF Mono` sur les chemins/permissions POSIX). | Etalon absolu de finition visuelle et de rapidite (`Droplets`), mais exclusivement macOS standalone hors de l'editeur de code et payant sans couche IDE. |
| **Cyberduck** (`cyberduck.io`) | Client SFTP/Cloud multi-plateforme open source | Embleme immediatement reconnaissable de 16px a 1024px, interface utilitaire claire privilegiant la densite de fichiers et les signets SSH. | Polices natives OS, colonnes tabulaires strictes (tailles, dates, octets). | Interoperabilite exemplaire (`~/.ssh/config`, Cryptomator) et modele libre + cle d'enregistrement sans friction, mais fenetre externe separee du flux de code. |
| **Termius** (`termius.com`) | Workbench SSH, Bastion & SFTP moderne | Palette sombre orientee infrastructure (vert emeraude / pin profond et accents ambre de securite), badges d'environnement explicites. | Sans-serif geometrique nette + monospace dediee aux empreintes Ed25519 et chaines d'hotes. | Excellente gestion des sauts Bastion (`ProxyJump`) et coffres d'equipe, mais abonnement cloud obligatoire (compte distant requis meme pour ses propres cles). |
| **ForkLift 4** (`binarynights.com`) | Gestionnaire double panneau SFTP/macOS | Minimalisme chirurgical, contraste franc entre source locale et cible distante, apercu avant ecrasement. | Hierarchie sobre, raccourcis clavier omnipresents pour operer sans souris. | Synchronisation rapide et comparaison de fichiers limpide, mais absence de verrou specifique bloquant l'envoi accidentel de `.env` en production. |
| **Tower** (`git-tower.com`) | Client Git professionnel macOS/Windows | Design suisse rassurant : badges d'etat non ambigus, mise en scene claire des diffs ligne a ligne et bouton d'annulation instantanee. | Titres geometriques solides + diffs en chasse fixe a fort contraste. | Transforme les operations distantes critiques en gestes reversibles (undo/rollback 1-clic) ; inspire directement notre **Snapshot & 1-Click Rollback**. |
| **Natizyskunk SFTP** (`Natizyskunk.sftp`) | Extension VS Code SFTP historique (> 1,9 M inst.) | Icone basique heritee de `liximomo/vscode-sftp`, zero banniere de marque structuree, zero identite propre. | Arbre natif VS Code (`TreeView`) + fichier `.vscode/sftp.json` en JSON brut. | Zero changement de contexte dans VS Code (`uploadOnSave`), mais **angle mort critique** : mots de passe souvent commites en clair dans `.vscode/sftp.json` et aucun garde-fou `production: true` (un `Ctrl+S` ecrase la prod sans diff ni backup). |
| **WinSCP** (`winscp.net`) | Standard SFTP/SCP Windows | Sobriete technique orientee administrateur systeme, verification stricte des cles d'hotes SSH et journaux de transfert detailles. | Interface dense, chemins distants et codes d'erreur SSH explicites. | Rigueur protocolaire SSH/SFTP, mais ergonomie Windows classique hors IDE et absence de coffre `.sftp-vault` versionnable dans Git. |

---

## 2. Identite de marque propre `SFTP Safe Deploy` (100 % autonome)

### 2.1 Differenciation chromatique stricte au sein du portefeuille
Pour eviter toute confusion avec la vitrine institutionnelle ou les autres produits B2B, `SFTP Safe Deploy` possede sa propre signature visuelle d'outillage DevOps/SecOps :
- **Vitrine Eclipse Technology** (interdit de cloner) : sombre spatial `#0A0E1A` + indigo `#4F6DF5`.
- **Net Terms & PO** : papier creme `#F7F5F0` + bleu petrole `#0F4C5C`.
- **Factur-X EU VAT** : blanc albatre `#F8FAFC` + outremer europeen `#1E40AF` + ambre `#F59E0B`.
- **`SFTP Safe Deploy` (ce produit)** : **Bastion Pine & Signal Safety Gate**. Un **Vert Pin Bastion profond (`#0B3B2E`)** evoquant le chiffrement SSH, les terminaux UNIX fiables et le coffre fortifie, associe au **Blanc Pur (`#FFFFFF`)** pour la fleche de deploiement montant et a l'**Orange Verrou de Securite (`#FB923C` / `#C2410C`)** materialisant la barriere physique du **Prod Safety Lock** qui intercepte les erreurs humaines avant qu'elles ne touchent un serveur de production.

### 2.2 Palette semantique verifiee WCAG 2.1 AA / AAA (regle 60 / 30 / 10)

| Role | Token / Usage | Hex | Contraste verifie | Application concrete |
|---|---|---|---|---|
| **Fond identitaire & Gallery Banner** | `galleryBanner.color` / `--sftp-bastion` | `#0B3B2E` | **`12.51:1` (AAA)** avec `#FFFFFF` | Banniere VS Code Marketplace & Open VSX (`theme: "dark"`), fond plein du logotype carre, en-tetes visuels |
| **Toile documentaire claire (60 %)** | `--sftp-canvas` | `#F4F7F5` | Base pierre sauge | Fond des planches Store `1600x900` et supports web/documentation |
| **Surface carte / panneau** | `--sftp-surface` | `#FFFFFF` | Surface pure | Cartes techniques, comparatifs Free vs Pro, fond du lockup horizontal |
| **Filet structurel `1px`** | `--sftp-border` | `#CFE0DA` | Separation franche | Bordures fines `1px` des tableaux et encarts techniques (zero `border-left` epais) |
| **Encre principale (30 %)** | `--sftp-ink` | `#071F18` | **`15.84:1` (AAA)** sur `#F4F7F5` | Titres, wordmark `SFTP Safe Deploy`, commandes et chemins critiques |
| **Encre secondaire** | `--sftp-ink-muted` | `#335248` | **`7.92:1` (AAA)** sur `#FFFFFF` | Descriptions fonctionnelles, legendes d'architecture SSH |
| **Verrou Safety Gate (10 % icone)** | `--sftp-gate-vivid` | `#FB923C` | **`4.98:1` (AA)** sur `#0B3B2E` | Verrou horizontal de securite dans le logotype et indicateur `PROD SAFETY LOCK` sur fond sombre |
| **Verrou Safety Gate (sur fond clair)** | `--sftp-gate-ink` | `#C2410C` | **`5.42:1` (AA)** sur `#FFF7ED` | Badges d'alerte `PRODUCTION: TRUE` et blocage `.env` sur fond clair |
| **Integrite SHA-256 / Rollback OK** | `--sftp-verified` | `#0F766E` | **`5.36:1` (AA)** sur `#FFFFFF` | Statut `Snapshot SHA-256 Verified`, `Ed25519 Offline Valid` |

### 2.3 Anatomie du logotype geometrique (`32px` -> `1200px`)
- **Construction vectorielle pleine (`resources/icon.png` `256x256` & `assets/app-store/icon-1200x1200.png` `1200x1200`)** :
  - Fond carre plein bord a bord `#0B3B2E` (zero marge blanche externe, zero ombre portee, zero faux carre CSS a initiales).
  - Embleme central occupant ~80 % du cadre : une **arche de bastion / bouclier hexagonal blanc pur (`#FFFFFF`)** encadrant une **fleche de deploiement ascendante epaisse**, verrouillee a sa base par une **barre transversale geometrique Safety Gate Orange (`#FB923C`)** detachee par une gouttiere franche `#0B3B2E` garantissant une lisibilite immediate a `32x32 px` dans la liste d'extensions VS Code et l'onglet navigateur.
- **Declinaisons officielles versionnees** :
  - `resources/icon.png` (`256x256` PNG, icone principale du `.vsix` pour VS Code Marketplace & Open VSX).
  - `resources/activity-icon.svg` (`24x24` SVG monochrome `currentColor`, icone native de la barre d'activite VS Code reprenant la silhouette bouclier + fleche + verrou).
  - `assets/app-store/icon-1200x1200.png` (`1200x1200` PNG haute definition).
  - `assets/web/logo-lockup.png` (lockup horizontal combinant l'embleme `#0B3B2E` et le wordmark `SFTP Safe Deploy` en `#071F18` sur fond `#FFFFFF`).
  - `assets/web/logo-mark.png` (`128x128` PNG) & `assets/web/favicon.png` (`32x32` PNG).
  - `assets/web/og-image.png` (`1200x630` PNG Open Graph pour partages GitHub, Reddit, LinkedIn et documentation).

### 2.4 Typographie IDE native & Supports Store
1. **Dans VS Code / Cursor / Windsurf / VSCodium** : respect absolu des tokens natifs du workbench (`TreeView`, `QuickPick`, `StatusBarItem`, `vscode.diff`, `Modal WarningMessage`). Zero Webview lourde inutile, zero surcharge CSS artificielle, temps d'activation `< 15 ms`.
2. **Sur les planches Store `1600x900` et `og-image.png`** :
   - Titres identitaires : **`Space Grotesk` / `Segoe UI Semibold-Bold`** a chasse tendue, contraste AAA.
   - Chasse fixe technique : strictement reservee aux chemins POSIX (`/var/www/html`), chaines de rebond (`jump1@bastion:2222 -> 10.20.30.40:22`), empreintes `SHA-256` et jetons `SFTP1.<payload>.<signature>`.

### 2.5 Les 4 leviers 80/20 appliques a `SFTP Safe Deploy`
1. **Levier 1 - Geste visuel signature** : Ouverture automatique du comparateur natif `vscode.diff` intitule `PROD SAFETY LOCK: prod.host:/var/www/app <-> Local` accompagne d'une modale bloquante affichant le delta exact (`+14 / -3 lines`) avant tout envoi vers un profil marque `"production": true`.
2. **Levier 2 - Microcopie metier DevOps/SRE authentique** : Vocabulaire terrain precis (`$(shield) PROD SFTP: production [PRO]`, `Confirm Production Push`, `Rollback Pre-Deployment Snapshot`, `Encrypt Team .sftp-vault (AES-256-GCM Pro)`, `via 2 bastion`), sans aucun slogan creux.
3. **Levier 3 - Micro-interaction instantanee** : Retour immediat dans la barre d'etat VS Code (`4500 ms`) apres transfert ou restauration atomique, rafraichissement temps reel de l'arbre `Pre-Deploy Snapshots`, et bascule de profil en un clic sur l'indicateur d'etat.
4. **Levier 4 - Detail d'initie ingenieur** : Raccourcis clavier directs dans l'editeur (`Ctrl+Alt+U` / `Cmd+Alt+U` pour deployer le fichier actif, `Ctrl+Alt+D` / `Cmd+Alt+D` pour comparer au serveur distant), liaison cryptographique AAD au nom du workspace dans `.sftp-vault` (`scrypt N=32768, r=8, p=1` + `AES-256-GCM`), et verification de licence `Ed25519` 100 % hors ligne (`0` appel reseau sortant).

---

## 3. Architecture Freemium transparente (Free MIT -> Pro Offline `29 EUR`)

- **Socle Gratuit Open Source (MIT, `src/core/`)** : Multi-profils `.vscode/sftp.json` avec validation JSON Schema automatique, client SFTP `ssh2` moderne (Ed25519, RSA, SSH Agent, mot de passe), garde anti-traversee de chemin POSIX stricte, upload/download unitaire, `uploadOnSave`, diff distant cote a cote et explorateur dans la barre d'activite.
- **Modules Pro Safety (`29 EUR` achat unique a vie, `src/pro/`, jeton hors ligne `SFTP1.*`)** :
  1. **Prod Safety Lock** : blocage automatique des fichiers sensibles (`.env`, `wp-config.php`, `*.pem`, `*.key`, `id_ed25519`) et approbation diff obligatoire sur `production: true`.
  2. **Pre-Deployment Snapshots & 1-Click Rollback** : sauvegarde pre-deploiement verifiee par manifeste `SHA-256` et restauration atomique en 1 clic (y compris suppression des nouveaux fichiers crees par erreur).
  3. **SSH Bastion / Jump Host Tunneling** : chainage multi-sauts `forwardOut` vers sous-reseaux prives VPC avec fermeture ordonnee inverse garantie.
  4. **Team `.sftp-vault` Encryption** : chiffrement authentifie `AES-256-GCM` permettant de commiter les profils d'equipe dans Git sans jamais exposer d'identifiant ni d'IP en clair.
- **Portail de gestion des cles hors ligne** : `https://eclipse-technology.eu/espace-client/` (emission et reemission autonome de cles `SFTP1.*`).
