# FTO · Finding the outlie

FTO generates synthetic corporate activity, detects potential data leaks in raw logs, and connects each detection to its supporting events. The Flask and React dashboard shows activity, detected incidents, and an optional evaluation against the simulator's reference labels. The generator and detector also run from Python without starting Flask.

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

Open [the local dashboard](http://127.0.0.1:5000). Select the sample, default, testing or fresh dataset when its five raw CSVs exist. Use **Run Detection** after replacing files in the selected dataset. Set `FTO_DATA_DIR` before starting Flask to make another dataset selectable. Set `FTO_MODEL_PATH` to a saved model to use a specific training run. Without an explicit model, Flask builds and saves a separate earlier synthetic normal baseline for the dataset's start date. For React development, keep Flask running and use `npm --prefix frontend run dev` to start Vite.

The timeline switches between daily event counts and outbound volume. The upper line shows daily totals and the lower bars show activity linked to detected incidents on the same dates. Point at the chart, tap it, or use the date buttons to inspect both values for a day. With the chart focused, use arrow keys to move one day at a time. Filter incidents by type, severity, department or date. Select an incident to see why it was flagged, its risk score, and the activity from sign-in to destination. Multi-day cases have a session tab for each day. Outbound volume uses IEC units and counts a matched attachment once. Open **Detection evaluation** below the investigation view to see performance when reference labels are available.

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
