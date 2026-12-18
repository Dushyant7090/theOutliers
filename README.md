# FTO · Finding the Outlier

FTO generates synthetic corporate activity, detects potential data leaks in raw logs, and connects each detection to its supporting events. The Flask and React dashboard opens on the Northstar portal feed. Live investigations combine sign-ins, email analysis, branch communications and vault activity. The synthetic CSV detector runs independently.

### Branch trust and controlled vault

Use Node.js 24, a current Chrome browser and the [local setup instructions](corporate-portal/README.md#local-setup). Provision credentials for the employees you intend to use. The portal and FTO share the fictional directory in `corporate-portal/backend/src/employees.json`. FTO also reads the CSV directory for additional employees. These controls assume a single trusted workstation.

1. Open [Branch Trust](http://127.0.0.1:5000/#branches) to inspect certificates, fingerprints and counts. Sales and HR belong to Scranton HQ, Engineering to Stamford, Finance to Nashua and IT to Utica. Sign in to [Northstar](http://127.0.0.1:5175) from two separate browser profiles, for example Sales EMP-0010 and Engineering EMP-0005. In **Branch Comms**, select the other branch in each window. Send a message or file and expand **Inspect Encrypted Envelope**. The receiving branch can open the content. Revoking either certificate prevents further sends and inbox access between those branches.
2. Open **Corporate Vault** as a department lead or administrator to store a UTF-8 text or CSV file up to 1 MiB. In **Admin & IAM Console → Vault Access Control**, choose the document and set a user override or add permitted departments. Deny takes precedence, followed by view-only, explicit grants, then ordinary department and repository access. The portal enforces these checks on preview, download, bulk export and share requests.
3. In [Live Access Monitor](http://127.0.0.1:5000/#live), inspect **Behavioral Baseline Deviation**. Streaming UEBA compares the trailing 24 hours against up to 30 previous days of employee and peer history with two days of department priors. Volume over three times the baseline adds 35, two distinct sensitive files exported without preview in the session add 30, and unusually broad access adds 35. At High risk (45–79), **Restrict Downloads** puts the account in read-only mode across sessions until released. Critical risk (80 or above) normally locks the account and terminates its sessions.
4. A Sales or Engineering decoy preview scores 65. Download, bulk export or external share of a decoy scores 95 and triggers automatic containment when enabled. Full department exports include accessible decoys. View the latest triggering employee in **Active Honeytokens**.
5. In [Email Security](http://127.0.0.1:5000/#email), analyze a suspicious message addressed to an employee. A match adds 25 contextual points for 24 hours, applied once per session on subsequent activity. **Escalate to Investigation** preserves the message, parsed headers and NLP score. Unescalated reports are kept in a 20-entry memory buffer unless separately saved. [Investigations](http://127.0.0.1:5000/#investigations) and [Overview](http://127.0.0.1:5000/#overview) show source labels and distinguish related context within 24 hours of escalation from the primary evidence.
6. In **Investigations → Verify Leaked File**, drop a recovered file and open its matching case. Sensitive downloads use a random invisible mark in up to eight data lines, skipping CSV headers. The mark changes the underlying text and may affect strict field comparisons. The checker requires a surviving mark and a matching row for an exact download match. At least two matching row fingerprints can suggest candidates when marks are stripped. This identifies a download session, and further evidence is needed to attribute a disclosure to a person.
7. Select **Verify Audit Integrity** in the live monitor. The first startup migrates previous portal events in row order. The verifier checks each event, indexed fields and chain head. The head lives in the same SQLite database, so an attacker able to rewrite the entire database could also replace it. The chain covers portal events, excluding mutable case notes and auxiliary tables.

### Verification

Build the dashboard first. Stop local services on ports 5000, 5175 and 8005 before running the integration scripts one at a time. Each script starts isolated services with temporary passwords, a separate journal and a disposable vault. The legacy check expects the default CSV dataset and the existing email model and evaluation data.

```powershell
python -m pytest -q
python tests/check_checkpoints.py
python tests/check_checkpoints.py --legacy
python -m pip install playwright
python tests/check_workspace.py
```

The last two commands are optional browser verification with installed Chrome. The office-network and managed-device checks use synthetic telemetry in pytest. HTTP checks run over loopback, with the test directory configured for business hours throughout the run.

### Security overview and live investigations

Follow the [Northstar setup instructions](corporate-portal/README.md#local-setup) and open [Security overview](http://127.0.0.1:5000/#overview). No simulator command is required for live monitoring. Session and alert state refresh about every second. Transfer totals and open case evidence refresh every two seconds. A disconnected portal can still show recorded transfers. A warning flags queued or missed events reported by the current portal process.

- Choose **Last 1h** or **Last 24h**. The graph uses rolling five-minute or hourly intervals. Select a bar to filter the log, then search by employee, client IP, file or recipient. Totals cover the full time window. Session and alert counts reflect current monitor state.
- **Data sent** measures UTF-8 file bytes on successfully finished Northstar download, bulk export and audit CSV responses. The count excludes HTTP/JSON overhead, page views, document previews and share requests. It cannot confirm that a client saved the file or forwarded it elsewhere. Northstar makes share policy decisions without sending external email. A share records the requested bytes and destination with zero bytes sent. The local Vite proxy appears as loopback.
- Three nonempty confidential or restricted file responses for one employee within five minutes add 45 points once per triggering session. Separate sessions can contribute evidence. Event IDs suppress retry duplicates. Repeated requests for the same file count separately. This signal calls for review and does not by itself establish misuse.
- Select **Investigate** on a transfer or **Escalate to Investigation** on an alert. FTO reuses the case for the same employee and session. Open **Flagged** to see rule evidence or **Transfers** to inspect destinations, then expand an event for identifiers, classification, browser information and policy context. Save notes, status and conclusion before downloading the JSON report. An unknown-email alert can be investigated without any account lock control.
- The live event journal, case records and notes persist in `data/detection/live.sqlite3`. Set `FTO_LIVE_DB` to choose another path. Live alert scoring and recent actions are process-local. The journal includes identifiers, IP addresses, recipients and User-Agent strings. Protect this file, the portal log and exported reports. There is no automatic retention limit. The monitor expects one Flask process on a trusted local machine and does not authenticate separate analysts. Do not expose the dashboard publicly.

### Live Access Monitor

The local Northstar Corporate Portal forwards its 21-field telemetry to FTO on port 5000 while keeping its JSONL log. High alerts start at 45 points and Critical alerts start at 80 points or an explicit policy trigger. The monitor shows the blocked operation, risk contributions and related ATT&CK references. [MITRE ATT&CK](https://attack.mitre.org/techniques/)

Critical alerts tied to an authenticated employee session automatically lock the portal account by default. The portal revokes every token for the account and enforces HTTP 423 across protected routes. Analysts can toggle automatic containment, lock or unlock an account, and escalate a live alert into Investigations. Checkpoint 1 and 2 validation use their original datasets and labels. [Portal setup and verification](corporate-portal/README.md#local-setup)

## Checkpoint 2 · Email Security

Open **Email Security** to submit a real email. **Paste Email** accepts the subject and body, with optional sender, recipient, Reply-To and headers. **Upload Email File** accepts an original `.eml` export. **Raw Email** accepts the full message source. In your mail client, look for **Show original**, **View source**, **Download message**, or **Save as**. The email analyzer operates independently of the corporate activity simulator.

The backend parses MIME with Python's standard email library and presents body text, links and attachment metadata. The 2 MiB request limit, bounded text and MIME depth limit apply locally. It never retrieves link targets or remote images and does not execute or extract attachments. The link checks use an offline Public Suffix List snapshot. Sender and Reply-To differences contribute context. Reported SPF, DKIM and DMARC values stay unverified even when a submitted header names a known provider. [Authentication-Results trust model](https://www.rfc-editor.org/rfc/rfc8601.html) · [Public Suffix List](https://publicsuffix.org/)

Configure trusted domains and addresses under **Trusted domains and identities**. The analyzer combines organization and directory comparisons, URL and attachment metadata, reported authentication failures, text indicators and the fitted content classifier. The strongest finding in each group contributes up to that group's cap. **Likely phishing** requires a strong corroborating indicator and the configured risk threshold. With no model, the API reports that content scoring is unavailable and returns static findings. Set `FTO_EMAIL_SETTINGS` to a local JSON file to override the thresholds, group caps or content-model weight in `email_security/analysis.py`.

### Research corpus and model

The acquisition command downloads two checksum-pinned text CSVs from the public mirror of Champa, Rabbi and Zibran's Phishing Email Curated Datasets. It uses Nazario phishing and legitimate comparison records and holds out SpamAssassin legitimate messages for a different-source negative test. SpamAssassin positive rows are excluded because spam labels alone cannot establish phishing. The mirror documents CC BY 4.0 attribution for the curated release. Underlying messages may contain personal data and retain source-specific restrictions. Keep the corpora and local model artifacts private. [Original dataset record](https://zenodo.org/records/8339691) · [Mirror schema, checksums and license](https://huggingface.co/datasets/kudzaiprichard/aura-phishing-email-corpus)

The fitter uses subject/body content, word and character TF-IDF and balanced logistic regression. Normalized email addresses and URL values, numeric identifiers and common transport header lines are removed or replaced before vectorization. Exact and near-duplicate filtering runs across both splits before training; the test positives are held-out Nazario records, not an independent modern phishing corpus. The model and vocabulary are exported to JSON under `data/email/`, with a separate test evaluation file. Flask loads the model lazily and reuses it for inference.

```powershell
python -m pip install -r requirements.txt -r requirements-email-training.txt
python -m email_security --download
npm --prefix frontend ci
npm --prefix frontend run build
python -m flask --app app run
```

The default fitter uses scikit-learn. If host application control blocks its native extension, `python -m email_security --download --backend scipy` explicitly fits a real TF-IDF and logistic regression model using SciPy instead. The local verification used SciPy because Windows Application Control rejected scikit-learn's native `_cyutility` module.

The verified run used **2,633 training** and **4,082 held-out** messages. The evaluation used subject and body only because the research records lack complete MIME and trusted authentication metadata. Standalone scoring used a 0.5 threshold, and combined scoring counted suspicious or likely phishing as flagged.

| Held-out result | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Standalone content model | 320 | 3,753 | 8 | 1 | 97.56% | 99.69% | 98.61% | 99.78% |
| Combined analyzer | 316 | 3,757 | 4 | 5 | 98.75% | 98.44% | 98.60% | 99.78% |

Source, age and message-style differences can influence these results. They do not estimate accuracy on today's inbox traffic.

### Local history and investigations

By default, the analysis result is returned to the browser without saving the submission. Opt in to keep the verdict, subject, sender and indicator summaries in local SQLite history. A separate checkbox retains the message text and technical evidence. Saved suspicious emails can use the existing investigation statuses, notes, conclusions and JSON export. Deleting a saved analysis removes its investigation notes. The application is designed for local use and has no multi-user authentication. The `/api/email/` routes cover analysis, upload, configuration, history, result retrieval, evaluation and model status.

Without a separate observed activity record, Email Security reports that no related corporate activity is available. Operators can configure `FTO_EMAIL_ACTIVITY_LINKS` as a local JSON map keyed by SHA-256 of the original submitted bytes. Each entry requires `message_id`, `recipient`, the existing activity `dataset`, `incident_id` and an observed supporting `event_id`. FTO verifies the file hash, Message-ID, recipient, and matching employee and evidence references before showing a link. The link represents a recorded association. Keep the mapping under the same control as the source activity records.

## Setup and execution

Use Python 3.14 for the pinned simulator version and Node.js 22.12 or newer for the dashboard.

```bash
python -m venv .venv
# Activate the environment, then run the following commands.
python -m pip install -r requirements.txt
python -m simulator.generate
python -m pytest
```

Activate with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in a POSIX shell. You can also call the virtual environment's Python directly.

| Argument | Default | Behavior |
| --- | --- | --- |
| `--employees` | `100` | Integer, minimum 5. Employees are distributed across the five departments. |
| `--days` | `30` | Positive integer. The repeated-transfer scenario requires at least 3 days. |
| `--seed` | `42` | Nonnegative integer. The same configuration and package versions reproduce the CSV bytes. |
| `--start-date` | `2025-01-06` | First local simulation date, in `YYYY-MM-DD` format. |
| `--scenarios` | All five scenarios | Space-separated scenario names from the incident table below, or `none` for normal-only data. |
| `--incidents-per-scenario` | `5` | Positive integer. The default generates 25 incidents. Employees can be reused when a group is smaller than the requested count. |
| `--output-dir` | `data` | Destination for `raw/` and `evaluation/` folders. Run one generator at a time per output directory. |

```bash
# Earlier normal baseline with legitimate exceptions and an empty evaluation CSV
python -m simulator.generate --seed 41 --start-date 2024-12-01 --scenarios none --output-dir data/baseline

# Separate evaluation run with a different seed
python -m simulator.generate --seed 73 --start-date 2025-02-10 --output-dir data/fresh

# Fit the model on the baseline, save it locally, and evaluate on the fresh dataset
python -m detection --training-dir data/baseline --dataset data/fresh --evaluate

# Reuse the saved model for detections in a different held-out run
python -m detection --dataset data --model data/detection/model.json

# Regenerate the committed sample
python -m simulator.generate --employees 10 --days 7 --seed 42 --incidents-per-scenario 1 --output-dir data/sample
```

The generator validates the data, reopens the six exported CSVs, checks their integrity, and prints row and incident counts. The detector loads only the five raw CSVs. The evaluation command reads the corresponding evaluation CSV after detection finishes.

### Stage 2 · Preprocessing and feature engineering

From the repository root, run the following command in PowerShell or a POSIX shell with the Python environment active. It exports features without training a model or producing incidents.

```bash
python -m preprocessing.pipeline --training-dir data/training/raw --testing-dir data/testing/raw --output-dir data/processed
```

Supply either a dataset root or its raw CSV directory. Use `--windows 7 30` to set lookback windows in calendar days and `--minimum-baseline-samples 5` to set the employee and department sample threshold. The command treats the designated training directory as a trusted normal-only reference corpus. It rejects overlapping event IDs. The original simulation splits use independent seeds on the same calendar dates. For chronological holdouts, point to an earlier normal-only split such as `data/baseline/raw` and use `--require-prior-training`. Rolling history is computed independently within each split in both modes.

| Artifact in each split | Grain and meaning |
| --- | --- |
| `normalized_events.csv` | One chronological UTC row per original event with its ID, employee, session and device keys, source filename, logical CSV row number (header is row 1), and source-specific fields as JSON. |
| `session_features.csv` | One row per session, cut off at its final observed event. Includes login outcomes and office-hours context, device indicators, file activity and permissions, outbound volume and approvals, email attachments, earlier-day history, and deviations from training baselines. |
| `employee_daily_features.csv` | One row per employee and active local calendar date (UTC+05:30). Events and transfer volume follow their local date. Sessions count on their first observed date. Includes day totals, previous active-day volume mean, median and population standard deviation, transfer frequency, recurring file/destination combinations, new devices, and changes in confidential file access. |
| `ml_features.csv` | One finite numeric vector per session, in the same order as the session CSV. It contains no IDs, labels, names, raw categorical values or timestamps. |
| `evidence_index.json` | Maps zero-based ML row offsets to session and source event IDs. Outbound entries record their preceding successful file read, matched network copies, approval and authorization context when supported by the logs. |

File counts and confidential accessed bytes count each successfully accessed file once per aggregation. The network record counts describe source telemetry. Transfer bytes use application-level outbound sends and attachments with matched copies counted once. A copy must share the session, the file and size, and occur within 90 seconds on the same local date. When classification cannot be traced to a preceding successful read, it is unknown. Rolling comparisons use only earlier active dates within the requested calendar window. Same-day recurring transfers contribute observation counts in the daily output, while the distinct-date feature counts matching earlier dates. No test data fit baselines or imputation values.

The shared artifacts in `data/processed/artifacts/` contain employee, department and population statistics for session activity, login times and frequency, file access, outbound traffic and attachments. Each statistic includes the sample count, median, interquartile range, and 95th and 99th percentiles. Session comparisons use an employee profile when the identity matches and enough observations exist, else the department or population reference. If the IQR is zero or no reference exists, the deviation is zero. Missing successful login times are marked in the session data and imputed using the training median when forming the model matrix. Byte features use signed `log1p`. The schema records the sorted feature names and learned imputation medians. Malformed required data and inconsistent references fail validation. Blank optional approval and file references are accepted.

Stage 3 can read the numeric matrix with the fixed schema and resolve supporting events through the matching evidence index. For Python integration, use `preprocessing.pipeline.prepare()` for an in-memory dataset or `run()` to fit and export both splits. The package separates ingestion, shared event relationships, aggregation, baselines and transformations. The existing detector, simulator, API and dashboard keep their established behavior. Generated artifacts stay ignored by Git.

### How detection works

- **Correlation.** Normalize all four activity logs into timestamped events. Within each employee, device and session, join an outbound network send or attachment to the preceding successful read using file ID and size. A matching email network copy or mail relay within 90 seconds contributes evidence to the attachment. It contributes no second copy of the bytes.
- **Behavior.** Build session features, employee-day counts and transfer volumes, and history computed strictly from previous active dates. Fit the NumPy Isolation Forest on earlier normal-only raw data, with authenticated overtime, approved backups and ordinary failed sign-ins included. The model uses 100 trees, subsamples up to 256 training sessions per tree, and scores observations using their average isolation path length. The saved JSON contains the trees, feature order, training dates, scores and employee and department transfer baselines. Use a known normal source for training. Training dates must precede the entire analysis dataset.
- **Rules.** Flag unapproved confidential sends, unapproved external confidential attachments, failed sign-ins followed by an unmanaged-device sign-in and unapproved send, confidential transfers above a baseline threshold, and repeated unapproved sends involving the same account, file and destination. For large transfers the default cutoff is the higher of 64 MiB and three times a normal 99th-percentile volume estimate. Employee and department estimates use the pooled baseline when history is sparse.
- **Incidents.** Merge signals on the same transfer or on the same session and destination. A recurring signal can link several sessions. The highest-weight rule supplies the title. Risk combines rule weights and a score based on how unusual the session was relative to training. The score prioritizes review. The result includes the triggered rules, explanations, exact event IDs, volumes and a chronological evidence trail. The current detector requires at least one rule to create a case and uses Isolation Forest scores to rank it. Inference is batch-mode because day aggregates include the whole observed day.
- **Evaluation.** Match detections and reference incidents one-to-one by employee, overlapping time windows and shared event IDs. The headline metrics use incidents as the unit. The confusion matrix uses deduplicated external network sends and external attachments as the unit, and counts unflagged, unlabeled outbound transfers as true negatives. Undefined rates are shown as unavailable.

Adjust thresholds and weights with a JSON file passed to `--settings` or `FTO_DETECTION_SETTINGS`. Settings include `failed_logins`, `auth_failure_window_minutes`, `repeat_days`, `repeat_window_days`, `min_large_transfer_bytes`, `baseline_multiplier`, `min_baseline_transfers`, `rule_weights`, `extra_rule_points`, `anomaly_points`, and the ascending `severity_thresholds` for Medium, High and Critical. A `rule_weights` override includes all five rule codes from the scenario table.

### Dashboard

```bash
npm --prefix frontend ci
npm --prefix frontend run build
python -m flask --app app run
```

Open [the local dashboard](http://127.0.0.1:5000). For offline testing, open **Data Sources** and select a dataset with all five raw CSVs. Use **Run Detection** after replacing files in the selected dataset. Set `FTO_DATA_DIR` before starting Flask to make another dataset selectable. Set `FTO_MODEL_PATH` to a saved model to use a specific training run. Without an explicit model, Flask builds and saves a separate earlier synthetic normal baseline for the dataset's start date. For React development, keep Flask running and use `npm --prefix frontend run dev` to start Vite.

**Investigations / CSV archive** opens offline cases. Use the search and filters, inspect the risk breakdown, and save a status, notes and conclusion for each incident. Offline records are scoped to the dataset and incident. Benchmark metrics remain available through the evaluation APIs.

`GET /api/datasets` lists available runs. `GET /api/overview` serves counts and incident summaries, `POST /api/detect` reruns detection, and `GET /api/incidents/<incident_id>` serves evidence. These endpoints operate without evaluation labels. `GET /api/evaluation` compares completed detections with reference labels. Pass `?dataset=<id>` to select a dataset. The browser and Flask routes are intended for local use.

## Project structure

```text
simulator/
  __init__.py          Python package
  config.py            Defaults, departments and simulation parameters
  employees.py         Fictional staff and file catalog
  normal_activity.py   Sessions, baseline activity and legitimate exceptions
  leak_scenarios.py    Simulated incident evidence and evaluation links
  validation.py        CSV contracts and integrity checks
  generate.py          CLI, generation and export
detection/             Preprocessing, detection rules, model, incident creation and evaluation
app.py                 Flask dashboard API and static serving
frontend/              React interface, Vite build and npm lockfile
data/sample/raw/       Committed demonstration CSVs
data/sample/evaluation/  Committed sample labels
data/raw/              Default generated activity CSVs
data/evaluation/       Default generated labels
tests/test_simulator.py
requirements.txt
.gitignore
README.md
```

## CSV contracts

CSV files are UTF-8 with headers. Activity timestamps use UTC ISO 8601 strings with second precision and the `Z` offset. Working-hour fields and daily dashboard buckets use UTC+05:30. All size and volume fields are integers in bytes. Optional text fields use an empty cell when absent. Event, session, device, file, approval, and incident IDs use deterministic UUIDv4-formatted strings. Event IDs are unique across all four logs. Session, device, file, and approval IDs recur when records describe the same entity.

### `employees.csv`

| Field | Type | Meaning / values |
| --- | --- | --- |
| `employee_id` | Text | Unique staff reference in the format `EMP-0001`. |
| `display_name` | Text | Fictional Faker-generated name. |
| `department` | Enum | `Engineering`, `Finance`, `HR`, `Sales`, `IT`. |
| `role` | Text | Department role such as Engineer or Finance Lead. |
| `email` | Text | Unique account at `fto.example`. |
| `primary_device_id` | UUID | Assigned managed device. An employee may use other devices in the activity logs. |
| `work_start_local` | Time text | Scheduled start in `HH:MM`, UTC+05:30. |
| `work_end_local` | Time text | Scheduled end in `HH:MM`, UTC+05:30. |
| `clearance_level` | Enum | `public`, `internal`, or `confidential`, in ascending order. Generated staff have internal or confidential clearance. |
| `authorized_repositories` | JSON array in CSV text | `shared` plus the department's repository. |

Department repositories are `product` for Engineering, `finance` for Finance, `people` for HR, `customers` for Sales, and `operations` for IT. A file operation requires the repository to appear in the employee's authorized list and the classification to be at or below their clearance. Permission to read a file and approval to send it externally are represented by different fields.

### Common columns in all four activity logs

| Field | Type | Meaning |
| --- | --- | --- |
| `event_id` | UUID | Globally unique event key. |
| `timestamp` | UTC timestamp text | When the event occurred. |
| `employee_id` | Text | Reference to `employees.employee_id`. |
| `session_id` | UUID | Groups activity for one employee and device, from login through logout. |
| `device_id` | UUID | Device used. Managed devices match the employee's primary device in this simulator. |

### `auth_logs.csv`

| Additional field | Type | Meaning / values |
| --- | --- | --- |
| `action` | Enum | `login` or `logout`. |
| `outcome` | Enum | `success` or `failure`. Failed login attempts can precede a successful login in the same session. |
| `device_managed` | Boolean | `True` for the managed device, `False` for an unmanaged device. |
| `source_zone` | Enum | `office` or `remote`. |

### `file_logs.csv`

| Additional field | Type | Meaning / values |
| --- | --- | --- |
| `file_id` | UUID | File key, shared with associated email attachments and network sends. |
| `repository` | Enum | `shared`, `product`, `finance`, `people`, `customers`, `operations`. |
| `classification` | Enum | `public`, `internal`, or `confidential`. Immutable for a generated file ID. |
| `action` | Enum | `read` or `write`. |
| `outcome` | Enum | `success` for generated file operations. |
| `file_size_bytes` | Positive integer | Size of the file in bytes. Immutable for a generated file ID. |

### `network_logs.csv`

| Additional field | Type | Meaning / values |
| --- | --- | --- |
| `destination_host` | Text | Synthetic destination host at a `.example` domain. |
| `destination_type` | Enum | `internal` for the corporate domain and its subdomains, `external` otherwise. |
| `bytes_sent` | Nonnegative integer | Outgoing bytes. File-linked transfers record the full file size. |
| `bytes_received` | Nonnegative integer | Incoming bytes on this synthetic flow. |
| `file_id` | Optional UUID | ID of the file sent. Empty for flows without an associated file. |
| `approval_ref` | Optional UUID | Synthetic approval reference for the operation, when present. |

### `email_logs.csv`

| Additional field | Type | Meaning / values |
| --- | --- | --- |
| `recipient_domain` | Text | Recipient's synthetic `.example` domain. |
| `recipient_type` | Enum | `internal` for `fto.example`, `external` for other domains. |
| `attachment_file_id` | Optional UUID | Attached file ID. Empty for messages without an attachment. |
| `attachment_size_bytes` | Nonnegative integer | Attachment size from 0 to 26,214,400 bytes (25 MiB). Zero indicates no attachment. |
| `approval_ref` | Optional UUID | Synthetic approval reference for an attachment, when present. |

### `ground_truth.csv`

One row per linked evidence event. Incident IDs and scenario names live in `evaluation/`. The header is present in normal-only runs.

| Field | Type | Meaning |
| --- | --- | --- |
| `incident_id` | UUID | ID shared by all evidence rows from one simulated case. |
| `scenario_type` | Enum | One of the five scenario codes below. |
| `employee_id` | Text | Employee ID associated with the linked event. |
| `event_id` | UUID | Reference to exactly one event in one of the four logs. |
| `incident_start` | UTC timestamp text | Inclusive timestamp of the earliest linked event. |
| `incident_end` | UTC timestamp text | Inclusive timestamp of the latest linked event. |

## Reconstructing an incident

Start with any one incident in the sample evaluation CSV and find its event IDs in the raw logs. Sort the linked rows by timestamp. Join related activity on employee, session and device IDs. Join an attachment or a file-linked transfer to the preceding file read through the file ID in the same session. Compare the read classification and size with the transfer or attachment details. An activity record can also be examined on its own by making these joins with the raw logs.

| Scenario code | Example investigation |
| --- | --- |
| `insider_data_leakage` | Find the employee's successful login and verify their clearance and repository access. Follow their confidential file reads to the matching outbound flows and inspect the destination and approval fields. |
| `account_compromise` | Order the sign-in attempts and look at the failures leading up to a successful unmanaged-device sign-in. Compare the device ID with the employee's assigned one, then follow the session to its file read and transfer. Legitimate sessions can also use unmanaged devices and have failed sign-ins. |
| `unauthorized_external_email` | Look up the attachment's file ID and verify its classification in the file log. Trace the external recipient and check whether approval was recorded. The internal mail-relay network event uses the same session, file ID, and transfer size as the attachment. |
| `large_confidential_transfer` | Join the external network flow to the file read and compare sent bytes with the department's ordinary flows. Review the destination and approval together. An authorized backup may transfer a similar amount. |
| `repeated_suspicious_transfers` | Group related external flows by employee, file and destination, and compare their local dates. Open each of the three sessions to verify its file read and transfer. |

The simulator checks globally unique event IDs, known employees, stable device ownership, login and logout order, file permission and size consistency, matching file reads, valid incident windows, and isolation of evaluation fields from the raw CSVs. Training and test runs both include routine activity and examples of overtime, failed sign-ins, approved confidential transfers and authorized backups.

## Limitations

The simulator models a single office time zone, one primary managed device per employee, stable permissions, and a fixed synthetic file catalog. Events represent complete application-level actions and transfers. Faker-generated names may happen to resemble real names. Rule coverage depends on file linkage, classification and trustworthy approval data. Matching of email and network copies uses timing and shared fields because the synthetic schema has no message or transfer correlation token. Metrics from synthetic data describe the selected dataset and should be validated on representative authorized records before operational use.
