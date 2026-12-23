# Blockchain-Based Secure EHR Prototype

A Streamlit electronic health records prototype using SQLite (WAL mode), AES-256-GCM file encryption, SHA-256 integrity checks, patient consent management, TOTP two-factor authentication, and a hash-linked SQLite audit ledger.

> **Important status note:** By default, file storage uses local AES-256-GCM encrypted files (`LOCAL-...` IDs) and the audit ledger is a SHA-256 hash chain inside SQLite. When configured in `.env`, encrypted files are pinned to **Pinata IPFS** (returning real IPFS CIDs) and audit transactions are mirrored to a **Hyperledger Fabric Gateway** (`FABRIC_GATEWAY_URL`). The Host Status and Audit Ledger panels display which backend is actually active.

---

## Remote Access Architecture (Tailscale Private Network)

- **One Host computer** runs the Streamlit app, SQLite database (`database/ehr.db`), encryption key (`database/encryption.key`), and encrypted files (`uploads/`).
- **Patient, Doctor, and Auditor computers** do not need Python, the database, or the encryption key. They only need a web browser and Tailscale access.
- **The Host computer must stay powered on and online** while others use the system.
- Traffic stays inside your private **Tailscale** tailnet. Do **not** open router ports or expose port `8501` to the public internet.

---

## Step 1: Host Computer Setup (Run Once)

1. **Create and activate the virtual environment, then install packages:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. **Create Host (`admin`), Doctor, and Auditor accounts with passwords you choose:**
   ```powershell
   .\.venv\Scripts\python.exe setup_host.py
   ```
   - Staff accounts (`admin`, `doctor`, `auditor`) must complete TOTP 2FA enrollment on first login using Google Authenticator, Microsoft Authenticator, or another TOTP app.
   - Patients can self-register in the browser.
3. **Install and sign in to Tailscale on the Host:**
   - Install Tailscale from https://tailscale.com/download and sign in to your Tailscale account.
   - Check the Host's private Tailscale IPv4 address (`100.x.y.z`):
     ```powershell
     tailscale ip -4
     ```
4. **Start the Host server:**
   ```powershell
   .\start_host.ps1
   ```
   (Or double-click `start_host.bat`.)
   - `start_host.ps1` binds Streamlit **only** to the Host's Tailscale IPv4 address (`http://100.x.y.z:8501`), not to `0.0.0.0` or the public internet.
   - If Tailscale is not connected, it falls back safely to `127.0.0.1:8501` (localhost only).
   - If Windows Defender Firewall prompts on first run, allow access on the **Private / Tailscale** network only.

---

## Step 2: Patient, Doctor, and Auditor Computer Setup

Each remote user computer only needs:
1. **Install Tailscale** (https://tailscale.com/download) and sign in to the same Tailscale network (or accept a Tailscale node share from the Host).
2. **Open any web browser** and visit the Host's private Tailscale URL printed by `start_host.ps1`, for example:
   ```text
   http://100.x.y.z:8501
   ```
3. Patients, Doctors, and Auditors can connect independently whenever the Host is online—other client computers do not need to be on at the same time.

---

## Backup and Restore (Host Only)

All data lives in `database/ehr.db`, `database/encryption.key`, and `uploads/`. Store backups in a safe offline/encrypted location outside Git.

- **Create a backup** (safe to run while the app is running; uses SQLite's online backup API and records SHA-256 checksums in `manifest.json`):
  ```powershell
  .\.venv\Scripts\python.exe backup_restore.py backup
  ```
- **Restore from a backup:**
  1. Stop the running Host server (`Ctrl+C` in the `start_host.ps1` window).
  2. Run restore (verifies SHA-256 checksums before replacing files, and saves a pre-restore safety snapshot first):
     ```powershell
     .\.venv\Scripts\python.exe backup_restore.py restore .\backups\ehr_backup_YYYYMMDD_HHMMSS_ffffff
     ```
  3. Start the Host server again with `.\start_host.ps1`.

---

## Optional: Pinata IPFS and Hyperledger Fabric (.env on Host Only)

Copy `.env.example` to `.env` on the Host machine (never commit `.env` to Git):

- **Pinata / IPFS (`PINATA_JWT`):**
  - When `PINATA_JWT` is set in `.env`, `modules/storage.py` pins **only AES-256-GCM encrypted bytes** (never plaintext) to Pinata IPFS and stores the real IPFS CID (`Qm...` / `bafy...`).
  - When `PINATA_JWT` is blank, it uses local encrypted storage (`LOCAL-...`) and reports `"Local Encrypted Storage (Pinata not configured)"`.
- **Hyperledger Fabric Gateway (`FABRIC_GATEWAY_URL`):**
  - When `FABRIC_GATEWAY_URL` is set to a running Fabric Gateway REST bridge (`POST /transactions`, `GET /health`), `modules/audit.py` mirrors audit/consent transactions to the Fabric network in addition to the local SQLite hash chain.
  - Running a local Hyperledger Fabric network requires Docker Desktop + Docker Compose (recommended 8–16 GB RAM, ~15 GB disk) to run Peer, Orderer, CA, and CouchDB containers.

---

## Tamper Detection & Live Dashboards

- **Ledger Cross-Check:** At upload, both the plaintext file SHA-256 and encrypted-file SHA-256 (plus owner/filename/CID metadata) are committed into the hash-linked ledger. Every view, download, and scheduled check compares the encrypted file, database metadata, and ledger commitment.
- **Deduplicated Alerts & Host Limit:** A failed check blocks viewing/download and raises one alert per unique unacknowledged problem for the affected Patient, any Doctor with active access, the Auditor, and the Host. Because SQLite and its local hash chain both reside on the Host, full OS compromise of the Host could modify both—Hyperledger Fabric reduces that single-host trust assumption.

---

## Flowchart Security & External Alerts (`.env` on Host Only)

- **Zero-Knowledge Proof Identity (`modules/zkp.py`):** Uses Schnorr Fiat-Shamir MODP-2048 proofs (`server-assisted` with AES-256-GCM encrypted witnesses).
- **Emergency Break-Glass Access:** Grants strictly time-bounded 1-hour access with mandatory justification (>= 10 characters), permanent audit trail, patient revocation, and immediate CRITICAL alerts.
- **Hybrid Trust, AI Risk & AGASA (`modules/trust_engine.py`, `modules/ai_predictor.py`, `modules/agasa.py`):** Combines real DB telemetry into Direct/Indirect/Hybrid trust scores, runs a calibrated synthetic logistic baseline risk predictor (explicitly labeled in the UI), and recommends storage routing via AGASA fitness scoring.
- **External Alert Broadcasting (`modules/notifications.py`):**
  - Leave `SMTP_*` and `TWILIO_*` blank in `.env` for **in-app alerts only** (honestly reported in Host Status & Security Settings).
  - Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` for outside-app email alerts, and/or `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` for SMS alerts.
  - Each user can set an optional alert email and phone number in **Security Settings**. External alerts never contain medical file contents, passwords, or keys.

