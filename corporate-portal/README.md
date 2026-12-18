# Northstar Enterprise Corporate Portal

Northstar runs locally on port 5175 (React) and port 8005 (Express). FTO runs on port 5000. Northstar sends its 21-field audit events to FTO and appends them to `backend/logs/telemetry.jsonl`. Employee and administrator credentials are provided at startup for the fictional identities in `backend/src/data.js`. Accounts without a configured password cannot sign in.

## Branch and vault keys

Use Node.js 24 and a current browser with Web Crypto support for X25519 and Ed25519. The FTO CA uses `data/detection/live.ca-key` next to the journal, or the same basename as `FTO_LIVE_DB`. Protect and back up both files together. Northstar stores encrypted documents, ACLs, download restrictions and branch envelopes in `backend/logs/vault/vault.sqlite3`. Set `PORTAL_VAULT_DIR` to move this directory. Set `PORTAL_VAULT_KEY` to a base64-encoded random 32-byte key before first use, or keep the generated `vault.key` with the database. Changing keys without migration makes old content unreadable. Document metadata remains searchable. Seed examples originate in source code.

The browser pins the root public key on first use. The CA signs branch certificates and escrows the private branch keys, wrapping them to an authorized browser's ephemeral key. Each message uses ephemeral X25519, HKDF-SHA256, AES-256-GCM, a fresh 12-byte IV, authenticated routing metadata and an Ed25519 signature. Northstar stores encrypted envelopes, sizes, content hashes and routing metadata. The workspace displays the most recent 50 envelopes and accepts attachments up to 1 MiB. The FTO dashboard receives metadata only. This model trusts the CA, the portal's authorization decisions and the browser code. Anyone with the branch keys and archived envelopes could recover their content. Revocation cannot erase delivered copies.

FTO service routes under `/api/branches` authenticate the method, path, timestamp, nonce and request digest using a shared HMAC key. A 60-second clock window and a persistent nonce cache guard against replay. Branch actions from the local dashboard use `/api/live/branches`. Northstar checks the registry on every send and also receives a signed revocation notice. Keep both applications on loopback.

## Local setup

Install dependencies from the repository root.

```powershell
python -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
npm --prefix corporate-portal run install:all
```

Configure a random `CONTAINMENT_SHARED_SECRET` of at least 32 characters in the environment shared by Flask and Node. Configure `PORTAL_ACCOUNT_PASSWORDS` as a JSON object keyed by employee ID. For example, this PowerShell snippet prompts locally and configures the Sales account for that terminal session.

```powershell
$env:CONTAINMENT_SHARED_SECRET = python -c "import secrets; print(secrets.token_urlsafe(32))"
$portalPassword = Read-Host "Sales account password (at least 12 characters)" -MaskInput
$env:PORTAL_ACCOUNT_PASSWORDS = @{ "EMP-0010" = $portalPassword } | ConvertTo-Json -Compress
Remove-Variable portalPassword
```

Start both processes with those same environment values.

```powershell
python -m flask --app app run --host 127.0.0.1 --port 5000
node corporate-portal/start.mjs
```

Open the [Corporate Portal](http://127.0.0.1:5175/) and the [FTO Live Access Monitor](http://127.0.0.1:5000/#live). The Sales fixture signs in as `employee0010@fto.example` with the password you configured. Other fictional accounts can be enabled by adding their employee IDs to the same JSON object before starting Northstar. The two startup commands are long-running. Run them in separate terminals with the same secret, or start them as child processes of the configured shell. The portal can also read its settings from `corporate-portal/.env`. Keep secrets out of version control.

With Node 24, the launcher reads the integration key from the process environment first, then the root .env used by Flask, then corporate-portal/.env. Only the integration key is imported from the root file. Portal credentials, share approval references and the shared key are excluded from the Vite child environment. Telemetry targets the local FTO ingest endpoint on 127.0.0.1 port 5000. Both event ingestion and the test reset route require service authentication. Resetting the transient monitor leaves the SQLite event journal and investigations intact.

## Authorization and containment

- Northstar offers only the modules returned by its server-side permission check. Document reads, downloads, exports and sharing are independently checked against the session identity, department and repository permissions. IAM management and raw audit APIs require the administrator role.
- Sessions use opaque tokens, expire after eight hours and are checked against the connection IP and User-Agent. The portal records the socket address and does not trust forwarded client headers. The local Vite proxy therefore appears as loopback.
- Three consecutive incorrect passwords lock a provisioned employee account and end its active sessions. A correct password before the third failure resets the count. After the third failure, sign-in stays blocked even with the correct password. FTO logs the brute-force alert and an analyst restores access with **Unlock Account**. Clearing the live monitor does not clear this lock.
- Email addresses outside the employee directory are denied on the first attempt. Three attempts for the same normalized address in five minutes trigger a Critical brute-force event in FTO's activity stream and throttle further attempts for that window. No employee account is created or locked.
- The containment API accepts loopback service requests with the configured shared secret. Browser requests and failed service authentication are rejected. FTO can revoke every active session on an attributed Critical alert. Critical evidence without a verified account remains visible in the activity stream without locking an employee.
- The live monitor shows the technical vector alongside the blocked request. Its ATT&CK tags are analyst references for the reported behavior. [MITRE ATT&CK](https://attack.mitre.org/techniques/)
- Credentials are hashed for verification in memory. Login lockouts persist in `backend/logs/login-locks.json` across portal restarts. Sessions, other active locks, live alerts and rate limits are process-local. The JSONL audit log survives a restart. Deploying to a shared production environment would require durable session and policy storage, managed credentials and a verified TLS/proxy setup. [Express security guidance](https://expressjs.com/en/advanced/best-practice-security/)

Run `python -m pytest -q` for the live scoring and containment tests. With the three services running and `EMP-0010` provisioned, run `python tests/check_live_portal.py` from the configured shell for the authorization and CP1/CP2 regression checks. Use disposable instances with fresh rate limits and isolated database and log files. The check resets transient FTO state, writes cases and exercises account locks. Configure PORTAL_APPROVED_SHARE_REFS to include an approved share check and provision EMP-0003 to include the audit CSV byte check.
