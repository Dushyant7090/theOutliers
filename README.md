# FTO · Finding the Outlier

FTO is a corporate security simulation, detection, and investigation platform covering two security workflows:
- **Checkpoint 1 — Data Leak Detection:** Generates corporate sign-in, file, network, and email telemetry, trains an Isolation Forest on normal activity, and flags unapproved confidential transfers.
- **Checkpoint 2 — Email Security & Impersonation Detection:** Generates corporate emails and user interactions, detects phishing and impersonation using identity checks, static rules, and a TF-IDF + Logistic Regression NLP classifier, and links email compromises to downstream data leaks.

---

## Quick Start (Clone & Run)

**Prerequisites:** Python `3.14` (recommended) and Node.js `22.12+`.

### 1. Clone and install dependencies

```bash
git clone https://github.com/Dushyant7090/theOutliers.git
cd theOutliers

python3.14 -m venv .venv
source .venv/bin/activate        # PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

npm --prefix frontend ci
npm --prefix frontend run build
```

### 2. Run the dashboard immediately (uses committed `data/sample` or generated `data/`)

```bash
python -m flask --app app run
```

Open **http://127.0.0.1:5000** in your browser.

### 3. Generate full datasets, train models, and run CLI pipelines

```bash
# 1) Earlier normal-only baseline (for training Isolation Forest & phishing NLP model)
python -m simulator.generate --seed 41 --start-date 2024-12-01 --scenarios none --output-dir data/baseline
python -m simulator.email_messages --dataset data/baseline --total-emails 2000 --phishing-per-scenario 30 --seed 2042 --split train --start-date 2024-12-01 --days 30

# 2) Full 30-day evaluation dataset (100 employees, ~52,800 activity events, 5,000 emails)
python -m simulator.generate
python -m simulator.email_messages --dataset data --total-emails 5000 --phishing-per-scenario 20 --seed 1042 --split eval

# 3) Run Checkpoint 1 leak detection + Checkpoint 2 email detection + evaluation
python -m detection --training-dir data/baseline --dataset data --evaluate
python -m phishing --training-dir data/baseline --dataset data --leak-model data/detection/model.json --evaluate
```

### 4. Run automated tests

```bash
python -m pytest
```

> **Tip for frontend development:** Keep Flask running (`python -m flask --app app run`) and start Vite dev server with `npm --prefix frontend run dev`.

---

## Project Structure

```text
theOutliers/
├── app.py                   # Flask API + static React dashboard server
├── requirements.txt         # Pinned Python dependencies
├── simulator/               # Synthetic telemetry & ground-truth generators
│   ├── config.py            # Departments, domains, simulation defaults
│   ├── employees.py         # Staff directory & file catalog
│   ├── normal_activity.py   # Routine activity & legitimate exceptions
│   ├── leak_scenarios.py    # 5 Checkpoint 1 data-leak scenarios
│   ├── email_messages.py    # 5,000+ email generator & 6 phishing scenarios
│   ├── validation.py        # Strict raw vs evaluation schema checks
│   └── generate.py          # Checkpoint 1 CLI generator
├── preprocessing/           # Stage 2 feature engineering & baseline artifacts
├── detection/               # Checkpoint 1 leak rules, Isolation Forest & SQLite workflow
├── phishing/                # Checkpoint 2 phishing & impersonation package
│   ├── email_parser.py      # Safe .eml parser (stdlib email) & manual submission parser
│   ├── ingestion.py         # Raw email & interaction CSV loader (no ground truth)
│   ├── features.py          # Domain normalization, IDN/Unicode checks, static URLs & attachments
│   ├── identity.py          # Directory impersonation & Reply-To analysis
│   ├── rules.py             # Configurable modular phishing detection rules
│   ├── classifier.py        # Extensible NLP interface (TF-IDF + Logistic Regression)
│   ├── scoring.py           # 0-100 risk score (deduplicated signal families) & explanations
│   ├── correlation.py       # Cross-checkpoint timeline builder (email -> leak)
│   ├── evaluation.py        # Separate NLP-only & Combined evaluation metrics
│   └── pipeline.py          # End-to-end orchestration & manual analysis helpers
├── frontend/                # React + Vite dashboard UI
│   └── src/
│       ├── main.jsx         # Navigation, Overview, Unified Investigations & Data Sources
│       ├── EmailSecurity.jsx# Email Security overview, Suspicious Inbox & Manual/.eml Analyzer
│       ├── Evaluation.jsx   # Checkpoint 1 & Checkpoint 2 Performance tables
│       └── LeakCharts.jsx   # Timeline & outbound destination charts
├── data/
│   ├── sample/              # Committed demo dataset (10 employees, 120 emails)
│   ├── baseline/            # Generated normal-only training split (gitignored)
│   └── raw/ & evaluation/   # Generated default 30-day dataset (gitignored)
└── tests/
    ├── test_simulator.py
    ├── test_preprocessing.py
    ├── test_detection.py
    └── test_phishing.py
```

---

## Detection Methodology

### Checkpoint 1 — Data Leak Detection (`detection/`)
1. **Session & Transfer Correlation:** Links authentication events, confidential file reads, and outbound network or email attachments (deduplicating internal mail relays within 90s).
2. **Behavioral Rules + Isolation Forest:** Flags unapproved confidential sends, unmanaged-device compromises (`2+` prior failed logins), anomalous large transfers (`max(64 MiB, 3 × p99)`), and 3-day recurring exfiltration, scored alongside a 100-tree NumPy Isolation Forest trained on earlier normal-only sessions.

### Checkpoint 2 — Email Security & Cross-Checkpoint Correlation (`phishing/`)
1. **Identity & Domain Engine (`identity.py`, `features.py`):** Compares `sender_name` and `sender_email` against `employees.csv`, normalizes domains, checks edit-distance lookalikes (`ft0.example`, `fto-corp.example`), Unicode homoglyphs/Punycode (`xn--`), cross-domain `Reply-To` mismatches, and known sender history. Single weak indicators (e.g., an external partner sharing a name or same-domain `Reply-To` alias) do not convict on their own.
2. **Modular Rule Engine (`rules.py`):** Evaluates 5 signal groups — **Sender Identity**, **Email Content** (credentials, wire/payment urgency, confidential export asks), **Static URLs** (link display-text vs `href` mismatches, IP hosts, `@` obfuscation, redirect query params — never fetched), **Attachment Metadata** (double extensions like `.pdf.exe`, unsafe scripts/executables, macro/HTML types — never executed), and **Simulated Authentication** (`fail`/`softfail` vs `none` treated as `unknown`).
3. **NLP Classifier (`classifier.py`):** Fits a scikit-learn `TfidfVectorizer` + `LogisticRegression` strictly on `(subject, body)` from a disjoint `train` split (`split="train"` vs `"eval"` template families, excluding `message_id`, `employee_id`, and scenario labels). Designed behind an abstract `EmailTextClassifier` interface for future transformer models.
4. **Explainable Risk Scoring (`scoring.py`):** Combines deduplicated rule-family contributions (with diminishing returns per family) and the NLP score into a `0–100` investigation priority score (`Low`, `Medium`, `High`, `Critical`), returning plain-English explanations, supporting evidence, and recommended next actions.
5. **Cross-Checkpoint Correlation (`correlation.py`):** Connects suspicious emails to Checkpoint 1 leaks **only** when `email_interactions.csv` records an interaction (`link_click` / `attachment_open`) by the same employee preceding the leak within the causal window (or sharing the session). Unclicked emails, reversed timestamps, and same-employee coincidences are rejected and never inferred as causal.

---

## Synthetic Benchmark Results (Default Run)

Generated using disjoint `train` (`2,000` emails in `data/baseline`) and `eval` (`5,000` emails in `data`, `120` phishing across all 6 scenarios + `4,880` legitimate including hard negatives):

| Evaluator | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **NLP Classifier Alone** (`TF-IDF + LogisticRegression`, threshold `0.5`) | 112 | 0 | 4,880 | 8 | 100.0% | 93.3% | 96.6% |
| **Combined Email Security Engine** (Identity + Rules + NLP) | 120 | 0 | 4,880 | 0 | 100.0% | 100.0% | 100.0% |

*Per-category detection (Combined vs NLP-only):* `suspicious_attachment` improved from `65.0%` (`13/20`, NLP-only on neutral wording) to `100.0%` (`20/20`) with metadata rules; `executive_impersonation` improved from `95.0%` (`19/20`) to `100.0%` (`20/20`); all remaining 4 categories (`trusted_domain_impersonation`, `credential_phishing`, `reply_to_mismatch`, `auth_spoofing`) achieved `100.0%`. Cross-checkpoint correlation linked **2** true phishing-to-leak chains while rejecting decoy same-employee coincidences.

> *Note:* Synthetic metrics measure performance on simulated `.example` datasets and should be validated on authorized enterprise telemetry before production deployment.

---

## Dashboard & API Reference

### Dashboard Views
- **Overview (`#overview`):** KPIs for Checkpoint 1 leaks and Checkpoint 2 email security, severity breakdown, peak days, and outbound destinations.
- **Investigations (`#investigations`):** Unified triage queue across **Data leaks**, **Phishing**, **Impersonation**, and **Cross-category correlated** incidents, with persisted SQLite status/notes/conclusion and JSON report downloads.
- **Email Security (`#email-security`):** Email security metrics, searchable/sortable suspicious inbox, Q&A investigation breakdown (`Who sent it?`, `Why flagged?`, safe plain-text body, SPF/DKIM/DMARC telemetry, static URLs, attachments, related leak timeline), and **Manual / `.eml` Analyzer**.
- **Data Sources (`#sources`):** Row counts for all loaded raw CSVs (`employees`, `auth_logs`, `file_logs`, `network_logs`, `email_logs`, `email_messages`, `email_interactions`).
- **Detection Performance (`#performance`):** Separate evaluation panels for Checkpoint 1 (Data Leak Detection) and Checkpoint 2 (NLP-only vs Combined Email Security + per-scenario rates).

### Key Flask Endpoints
| Endpoint | Purpose |
| --- | --- |
| `GET /api/datasets`, `GET /api/emails/datasets` | List available dataset runs (`sample`, `default`, `testing`, `fresh`) |
| `GET /api/overview`, `POST /api/detect` | Checkpoint 1 leak overview & re-run |
| `GET /api/emails/overview`, `POST /api/emails/detect` | Checkpoint 2 email overview, inbox, & correlations |
| `GET /api/emails/<message_id>` | Detailed analysis for a single email |
| `GET /api/emails/impersonations`, `GET /api/emails/correlations` | Impersonation findings & cross-checkpoint correlation chains |
| `POST /api/emails/analyze` | Analyze pasted email JSON or uploaded `.eml` file (`<= 5 MiB`, stdlib `email`) |
| `PUT /api/incidents/<id>/investigation`, `PUT /api/emails/<id>/investigation` | Save SQLite investigation status, notes, and conclusion |
| `GET /api/evaluation`, `GET /api/emails/evaluation` | Independent Checkpoint 1 & Checkpoint 2 evaluation metrics |

---

## CSV Data Contracts

<details>
<summary>Expand full schema specifications for all raw and evaluation CSVs</summary>

All CSVs are UTF-8 with headers, UTC ISO 8601 (`Z`) timestamps (displayed in `UTC+05:30`), integer byte sizes, and strict separation of `evaluation/` labels from `raw/` tables.

### Checkpoint 1 Tables
- **`raw/employees.csv`**: `employee_id`, `display_name`, `department` (`Engineering|Finance|HR|Sales|IT`), `role`, `email` (`@fto.example`), `primary_device_id`, `work_start_local`, `work_end_local`, `clearance_level` (`public|internal|confidential`), `authorized_repositories`.
- **`raw/auth_logs.csv`**: `event_id`, `timestamp`, `employee_id`, `session_id`, `device_id`, `action` (`login|logout`), `outcome` (`success|failure`), `device_managed`, `source_zone` (`office|remote`).
- **`raw/file_logs.csv`**: `event_id`, `timestamp`, `employee_id`, `session_id`, `device_id`, `file_id`, `repository`, `classification`, `action` (`read|write`), `outcome`, `file_size_bytes`.
- **`raw/network_logs.csv`**: `event_id`, `timestamp`, `employee_id`, `session_id`, `device_id`, `destination_host`, `destination_type`, `bytes_sent`, `bytes_received`, `file_id`, `approval_ref`.
- **`raw/email_logs.csv`**: `event_id`, `timestamp`, `employee_id`, `session_id`, `device_id`, `recipient_domain`, `recipient_type`, `attachment_file_id`, `attachment_size_bytes`, `approval_ref`.
- **`evaluation/ground_truth.csv`**: `incident_id`, `scenario_type`, `employee_id`, `event_id`, `incident_start`, `incident_end`.

### Checkpoint 2 Tables
- **`raw/email_messages.csv`**: `message_id`, `timestamp`, `sender_name`, `sender_email`, `recipient_email`, `employee_id`, `direction` (`internal|inbound|outbound`), `reply_to`, `subject`, `body`, `urls` (JSON list), `attachment_names` (JSON list), `attachment_types` (JSON list), `attachment_sizes` (JSON list), `spf_result`, `dkim_result`, `dmarc_result`.
- **`raw/email_interactions.csv`**: `interaction_id`, `message_id`, `timestamp`, `employee_id`, `session_id`, `device_id`, `action` (`link_click|attachment_open`), `target_url`, `attachment_name`, `outcome`.
- **`evaluation/email_ground_truth.csv`**: `email_incident_id`, `message_id`, `scenario_type` (`executive_impersonation|trusted_domain_impersonation|credential_phishing|suspicious_attachment|reply_to_mismatch|auth_spoofing`), `is_phishing`, `employee_id`, `linked_leak_incident_id`, `linked_session_id`, `template_family`.

</details>

---

## Limitations

- All domains use RFC 2606 `.example` domains and synthetic content; no real emails are sent, no remote URLs are fetched, and no executable attachments are generated.
- Simulated SPF/DKIM/DMARC fields reflect synthetic or parsed header telemetry rather than independent live DNS verification.
- URL and attachment checks are static metadata analyses only.
- Cross-checkpoint correlations reflect temporal sequences and recorded interaction evidence to prioritize human review rather than proving automated causality.
