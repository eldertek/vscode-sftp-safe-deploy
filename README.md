<p align="center">
  <img src="https://raw.githubusercontent.com/eldertek/vscode-sftp-safe-deploy/main/assets/web/logo-lockup.png" alt="SFTP Safe Deploy" width="460" />
</p>

<h1 align="center">SFTP Safe Deploy</h1>

<p align="center">
  <strong>Fast, zero-telemetry SFTP/SSH workspace deployment for VS Code, Cursor, Windsurf, and VSCodium - engineered with offline Production Safety Gates, SHA-256 1-click rollback, Bastion multi-hop tunnels, and AES-256-GCM team vaults.</strong>
</p>

<p align="center">
  <a href="https://github.com/eldertek/vscode-sftp-safe-deploy/releases/tag/v0.1.0">GitHub Release v0.1.0 (.vsix)</a> ·
  <a href="https://eclipse-technology.eu/espace-client/">Offline Pro License Portal</a> ·
  <a href="https://github.com/eldertek/vscode-sftp-safe-deploy/issues">Issue Tracker</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/eldertek/vscode-sftp-safe-deploy/main/assets/app-store/01-prod-safety-lock-workbench.png" alt="SFTP Safe Deploy - Prod Safety Lock, SHA-256 Snapshots and Bastion Tunnels" width="880" />
</p>

---

## Why Teams Switch to SFTP Safe Deploy

Legacy `.vscode/sftp.json` extensions made live server editing convenient, but introduced two severe operational hazards:
1. **Silent Production Overwrites**: A reflexive `Ctrl+S` with `uploadOnSave` active can overwrite a live production controller or upload `.env` secrets in milliseconds without diff review or backup.
2. **Plaintext Team Credentials**: Sharing `.vscode/sftp.json` across an agency or engineering team often leaks SSH host IPs, usernames, or passwords into Git history.

**SFTP Safe Deploy** keeps the instant, zero-context-switch `.vscode/sftp.json` workflow on a modern Node 20+ `ssh2` stack (`Ed25519`, `RSA`, `SSH Agent`, strict POSIX path-traversal guards) while adding deterministic, **100% offline Pro safety gates**.

---

## Feature Matrix: Free MIT Core vs Pro Safety Suite

| Capability | Free Core (MIT) | Pro Safety Suite (`29 EUR` Lifetime) |
|---|---|---|
| Multi-environment `.vscode/sftp.json` (`dev`, `staging`, `production`) + JSON Schema | Included | Included |
| Modern `ssh2` SFTP upload (`Ctrl+Alt+U`), download & `uploadOnSave` | Included | Included |
| Side-by-side remote diff in native VS Code editor (`Ctrl+Alt+D`) | Included | Included |
| Activity Bar **Remote Targets** switcher & POSIX path-traversal protection | Included | Included |
| Zero telemetry, zero cloud account, 100% local execution | Included | Included |
| **Prod Safety Lock** (`production: true` secret file blocker + mandatory diff modal) | - | **Included (`SFTP1.*`)** |
| **Pre-Deploy Snapshots & 1-Click Rollback** (SHA-256 verified blob archive) | - | **Included (`SFTP1.*`)** |
| **SSH Bastion / Jump Host Tunneling** (single-hop & chained multi-hop `forwardOut`) | - | **Included (`SFTP1.*`)** |
| **Team `.sftp-vault` Encryption** (`scrypt N=32768` + `AES-256-GCM` + workspace AAD) | - | **Included (`SFTP1.*`)** |

---

## Quick Start in 60 Seconds

1. Open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) and run **`SFTP Safe Deploy: Initialize .vscode/sftp.json Profile`**.
2. Configure your `staging` and `production` targets with full JSON Schema IntelliSense:

```json
{
  "defaultProfile": "staging",
  "profiles": {
    "staging": {
      "protocol": "sftp",
      "host": "staging.example.eu",
      "port": 22,
      "username": "deploy",
      "privateKeyPath": "~/.ssh/id_ed25519",
      "remotePath": "/var/www/staging",
      "environment": "staging",
      "production": false,
      "uploadOnSave": true
    },
    "production": {
      "protocol": "sftp",
      "host": "10.20.30.40",
      "port": 22,
      "username": "deploy",
      "privateKeyPath": "~/.ssh/id_ed25519",
      "remotePath": "/var/www/html",
      "environment": "production",
      "production": true,
      "uploadOnSave": false,
      "jumpHost": [
        {
          "host": "bastion.example.eu",
          "port": 2222,
          "username": "ops",
          "privateKeyPath": "~/.ssh/id_ed25519"
        }
      ]
    }
  }
}
```

3. Press **`Ctrl+Alt+D`** (`Cmd+Alt+D` on macOS) on any open file to compare local changes against the remote server, or **`Ctrl+Alt+U`** (`Cmd+Alt+U`) to deploy through Safe Deploy.

---

## Deep Dive: Pro Production Safety Architecture

### 1. Prod Safety Lock (`"production": true`)
- Automatically blocks accidental uploads matching `eclipseSftp.sensitivePatterns` (`.env`, `.env.*`, `wp-config.php`, `config.php`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.sftp-vault`).
- Fetches current remote bytes, opens native `vscode.diff` (`PROD SAFETY LOCK: host:/remote/path <-> Local`), displays exact `+added / -removed` line counts, and requires explicit **`Confirm Production Push`** approval.

### 2. SHA-256 Pre-Deployment Snapshots & Atomic 1-Click Rollback
- Before mutating any file on a remote host, `SnapshotManager` archives the previous remote blob alongside a signed SHA-256 manifest.
- Running **`SFTP Safe Deploy: Rollback Pre-Deployment Snapshot (Pro)`** verifies local blob SHA-256 integrity before touching the remote host, restores overwritten files byte-for-byte, and cleanly deletes newly created files that did not exist prior to deployment.

### 3. Multi-Hop SSH Bastion / Jump Host Tunneling
- Chains arbitrary SSH hops (`bastion-edge:2222 -> bastion-inner:22 -> 10.20.30.40:22`) over in-memory `forwardOut` streams without spawning external shell processes or leaving orphan sockets (guaranteed reverse-order teardown).

### 4. Git-Safe Team `.sftp-vault` (`AES-256-GCM` + `scrypt`)
- Run **`SFTP Safe Deploy: Encrypt Team .sftp-vault (AES-256-GCM Pro)`** to derive a 256-bit key via `scrypt` (`N=32768, r=8, p=1`) and seal `.vscode/sftp.json` with `AES-256-GCM` bound via Additional Authenticated Data (AAD) to the workspace folder name.
- Commit `.sftp-vault` safely to Git while keeping `.vscode/sftp.json` gitignored. Teammates unlock profiles strictly in RAM for the current editor session via **`Unlock Team .sftp-vault into Session (Pro)`**.

---

## Commands & Keybindings Reference

| Command | Title | Default Shortcut | Tier |
|---|---|---|---|
| `eclipseSftp.initConfig` | Initialize `.vscode/sftp.json` Profile | - | Free |
| `eclipseSftp.switchProfile` | Switch Active Environment Profile | Status Bar Click | Free |
| `eclipseSftp.uploadActiveFile` | Upload Active File | `Ctrl+Alt+U` / `Cmd+Alt+U` | Free / Pro Gate |
| `eclipseSftp.uploadFile` | Upload File (Safe Deploy) | Explorer Context Menu | Free / Pro Gate |
| `eclipseSftp.downloadFile` | Download File from Remote | Explorer Context Menu | Free |
| `eclipseSftp.diffWithRemote` | Diff Local File Against Remote | `Ctrl+Alt+D` / `Cmd+Alt+D` | Free |
| `eclipseSftp.rollbackSnapshot` | Rollback Pre-Deployment Snapshot | Command Palette | Pro |
| `eclipseSftp.encryptVault` | Encrypt Team `.sftp-vault` (`AES-256-GCM`) | Command Palette | Pro |
| `eclipseSftp.unlockVault` | Unlock Team `.sftp-vault` into Session | Command Palette | Pro |
| `eclipseSftp.activateLicense` | Activate Offline Pro License (`SFTP1.*`) | Command Palette | Pro |
| `eclipseSftp.licenseStatus` | Show Pro License Status | Command Palette | Free / Pro |

---

## Zero Telemetry & Offline Licensing

- **Zero Telemetry**: SFTP Safe Deploy never phones home, never collects analytics, and never transmits hostnames, file paths, or credentials to any third-party server. The only network connections opened are the direct SSH/SFTP sessions explicitly configured in your workspace profile.
- **100% Offline Ed25519 Verification**: Pro keys (`SFTP1.<payload>.<signature>`) are verified locally inside Node `crypto` / WebCrypto against Eclipse Technology's embedded 32-byte Ed25519 public key (`air-gapped` and corporate firewall friendly).
- **Manage or Reissue Keys**: [https://eclipse-technology.eu/espace-client/](https://eclipse-technology.eu/espace-client/)

---

## License

- **Core SFTP (`src/core/`)**: MIT License (`LICENSE`).
- **Pro Safety Modules (`src/pro/`)**: Eclipse Commercial License (`LICENSE`).
- Crafted by **Eclipse Technology** ([eclipse-technology.eu](https://eclipse-technology.eu)).
