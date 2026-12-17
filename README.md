# FTO · Finding the outlie

FTO generates synthetic corporate activity and evidence for simulated confidential data leaks. The React dashboard uses Flask to display activity and trace labeled incidents back to their synthetic source events. The same CSVs can be used from Python without running the dashboard.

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
# Normal baseline with legitimate exceptions and an empty evaluation CSV
python -m simulator.generate --seed 42 --scenarios none --output-dir data/training

# Separate evaluation run with a different seed
python -m simulator.generate --seed 43 --incidents-per-scenario 5 --output-dir data/testing

# Regenerate the committed sample
python -m simulator.generate --employees 10 --days 7 --seed 42 --incidents-per-scenario 1 --output-dir data/sample
```

The generator validates the data, reopens the six exported CSVs, checks their integrity, and prints row and incident counts. For future experiments, point ingestion at the selected run's `raw/` directory. Use the corresponding `evaluation/` CSV to compare results after running a detector.

### Dashboard

```bash
npm --prefix frontend ci
npm --prefix frontend run build
python -m flask --app app run
```

Open [the local dashboard](http://127.0.0.1:5000). Flask uses the default dataset when all six generated CSVs are available and falls back to the committed sample otherwise. To inspect another run, set `FTO_DATA_DIR` to its output directory before starting Flask. In PowerShell, use `$env:FTO_DATA_DIR = 'data/testing'` or remove the setting with `Remove-Item Env:FTO_DATA_DIR`. Restart Flask after replacing the dataset. For React development, keep Flask running and use `npm --prefix frontend run dev` to start the Vite server.

The timeline toggles between event counts and outbound volume by local day. Amber markers indicate days with linked incident evidence. The incident list filters by scenario. Selecting a case opens an animated flow from sign-in to destination and a session-level evidence table. Cases spanning several days provide a separate session tab for each day. Volume uses IEC units and includes external network bytes sent plus externally addressed attachments. Internal mail-relay traffic is excluded from the outbound total to avoid counting an attachment twice.

`GET /api/overview` serves dataset counts, per-day series and incident summaries. `GET /api/incidents/<incident_id>` serves the linked evidence for a selected case. The dashboard reads synthetic data and presents existing evaluation labels. The browser and Flask routes are intended for local use.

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
app.py                 Read-only Flask dashboard API and static serving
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

The simulator models a single office time zone, one primary managed device per employee, stable permissions, and a fixed synthetic file catalog. Events represent complete application-level actions and transfers. It produces no packet captures, attachment contents, or evidence from outside the simulator. Faker can generate names that happen to resemble real names. Synthetic behavior and scenario frequencies are unsuitable for estimating real-world detection rates without validation against representative authorized data. Future ingestion can map source events into these CSV contracts, with source-specific normalization and identity resolution handled at that stage.
