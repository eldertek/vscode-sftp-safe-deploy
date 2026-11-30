# Changelog

All notable changes to **SFTP Safe Deploy** (`eclipse-technology.sftp-safe-deploy`) are documented in this file.

## [0.1.0] - 2026-11-30

### Added
- **Free MIT Core (`src/core/`)**: Multi-environment `.vscode/sftp.json` parser with JSON Schema IntelliSense (`schema/sftp.schema.json`), strict POSIX path-traversal guard, modern Node 20+ `ssh2` SFTP upload (`Ctrl+Alt+U`), remote download, side-by-side `vscode.diff` (`Ctrl+Alt+D`), optional `uploadOnSave`, and Activity Bar **Remote Targets** & **Pre-Deploy Snapshots** tree views.
- **Offline Ed25519 Pro License Verifier (`SFTP1.*`)**: Synchronous `node:crypto` and asynchronous WebCrypto `SubtleCrypto` signature verification against Eclipse Technology's 32-byte production public key with zero outbound network calls.
- **Prod Safety Lock (`production: true`)**: Automatic sensitive secret pattern blocker (`.env`, `.env.*`, `wp-config.php`, `config.php`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.sftp-vault`) and mandatory side-by-side remote diff confirmation modal before mutating production hosts.
- **Pre-Deployment Snapshots & 1-Click Rollback**: SHA-256 verified blob archiving prior to remote overwrites with atomic 1-click restore (including automatic removal of newly created files).
- **SSH Jump Host / Bastion Tunneling**: Single-hop and chained multi-hop `forwardOut` TCP streams to private VPC hosts with deterministic reverse teardown.
- **Team `.sftp-vault` Encryption**: `scrypt` (`N=32768, r=8, p=1`) + `AES-256-GCM` authenticated credential vault bound via AAD to the workspace folder name for safe Git versioning.
- **Standalone Brand Identity & Official Store Pipeline**: Dedicated Bastion Pine (`#0B3B2E`) & Safety Gate (`#FB923C`) geometric visual identity, `STORE_SUBMISSION.md`, and automated `@vscode/vsce` + `ovsx` publishing tool (`tools/publish_stores.mjs`).
