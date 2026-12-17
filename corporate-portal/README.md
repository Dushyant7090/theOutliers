# Northstar Enterprise — Corporate Employee Portal (`corporate-portal/`)

A completely self-contained corporate intranet web application built inside `corporate-portal/`, isolated from the main FTO security platform.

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
- **Optional External Forwarding:** Set `TELEMETRY_FORWARD_URL` in `corporate-portal/.env` to stream events via HTTP POST without blocking portal responses.
