# Northstar Enterprise — Corporate Employee Portal (`corporate-portal/`)

A corporate intranet demo that runs inside `corporate-portal/` and forwards its security telemetry to FTO when the Live Access Monitor is running.

## Ports & Architecture

- **Frontend (React + Vite + Tailwind CSS v4):** `http://localhost:5175` (proxies `/api` to backend)
- **Backend (Node.js + Express):** `http://localhost:8005`
- **Telemetry Log Output:** `corporate-portal/backend/logs/telemetry.jsonl` (structured JSON events aligned with FTO's log schema)

## Quick Start (Single Command)

```bash
cd corporate-portal
npm run install:all
npm start
```

Then open **http://127.0.0.1:5175**.

## Seeded Employee Accounts (Aligned with FTO `employees.csv`)

All accounts can also be filled in one click via the collapsible **Demo Accounts** drawer on the login screen.

| Employee ID | Name | Department | Role | Email | Password |
| --- | --- | --- | --- | --- | --- |
| `EMP-0010` | Ryan Munoz | Sales | Sales Lead | `employee0010@fto.example` | `Northstar@Sales10` |
| `EMP-0007` | Abigail Shaffer | Finance | Finance Lead | `employee0007@fto.example` | `Northstar@Fin07` |
| `EMP-0002` | Noah Rhodes | HR | People Lead | `employee0002@fto.example` | `Northstar@HR02` |
| `EMP-0005` | Cristian Santos | Engineering | Engineering Lead | `employee0005@fto.example` | `Northstar@Eng05` |
| `EMP-0006` | Connie Lawrence | Engineering | Engineer | `employee0006@fto.example` | `Northstar@Eng06` |
| `EMP-0001` | Allison Hill | IT | Operations Lead | `employee0001@fto.example` | `Northstar@Ops01` |
| `EMP-0003` | Angie Henderson | IT | Administrator (`ADMIN`) | `employee0003@fto.example` | `Northstar@Admin03` |

## Features & Security Telemetry

- **Session Context Toggle:** Configure `Managed` vs `Unmanaged` device, `Bengaluru Office` vs `External IP`, and `Business Hours` vs `Off-Hours (02:15 AM IST)` at sign-in.
- **Departmental Vaults:** Executive Overview, Sales & Revenue (`CONFIDENTIAL`), Finance Vault (`RESTRICTED`), HR & People (`CONFIDENTIAL`), Operations & Engineering (`RESTRICTED`), and Admin & IAM Console (`ADMIN ONLY`).
- **Interactive Security Events:** Every login/logout, view, file download, bulk export, external share attempt, cross-department `403`, and privilege-escalation attempt emits structured JSON telemetry with `UTC+05:30` timestamps.
- **FTO forwarding:** Events append to the local JSONL log and forward in order to `http://127.0.0.1:5000/api/events/ingest` by default. Failed deliveries retry while the portal is running. The HTTP response to the employee does not wait for FTO.
- **Account containment:** A shared-secret authenticated request from FTO locks an account and revokes all its active sessions. Browser tabs poll session status every 1.5 seconds and share lockout notices across tabs. Unlocking permits a fresh sign-in. Revoked tokens remain invalid.

### Run the integrated demo

Install dependencies with `npm --prefix corporate-portal run install:all`. Copy `corporate-portal/.env.example` to `corporate-portal/.env` if you need to change a default. Build the main FTO frontend with `npm --prefix frontend run build`, then run these commands from the repository root in separate terminals:

```powershell
python -m flask --app app run --host 127.0.0.1 --port 5000
node corporate-portal/start.mjs
```

Open [Live Access Monitor](http://127.0.0.1:5000/#live) and the [Corporate Portal](http://127.0.0.1:5175/). The portal API stays on port 8005. Both services share the local demo secret in the example configuration. Set the same `CONTAINMENT_SHARED_SECRET` in the Flask environment and the portal configuration if changing it. Keep these services on loopback. The demo exposes test credentials and simulates device trust, network and working-hour context. External shares require a reference configured in `PORTAL_APPROVED_SHARE_REFS`.

Run `python tests/check_live_portal.py` with the three services started and no existing sessions under the Sales demo account. It verifies ordinary Sales access, two-session containment after a Finance access denial, blocked sign-in, unlock, reset and the benchmark API values. FTO resets its live state and releases its own recorded locks. Portal session and account lock registries are in memory and reset on portal restart, while its telemetry JSONL log remains available.
