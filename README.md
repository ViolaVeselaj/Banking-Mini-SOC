# Banking Mini-SOC

A Python-based university Cybersecurity project that prepares authentication events for a simulated banking and e-Banking Security Operations Center (SOC). The project validates a selected event dataset, stores it in SQLite, runs rule-based detections, produces structured security alerts, and provides a compact Streamlit analyst workspace for historical authentication review, alert inspection, triage, and incident analysis.

## Banking and e-Banking context

The project uses login events to model how a bank's online banking application might record authentication activity, such as successful and failed sign-ins, account identifiers, source IPs, device types, and country. The banking/e-Banking scenario is simulated for coursework; this data is not a live bank feed and the project is not a production security system.

The source is the synthesized Login Data Set for Risk-Based Authentication (RBA), available at [Zenodo record 6782156](https://zenodo.org/records/6782156). The original RBA records and source documentation remain in the sibling `Dataset/` directory. The selected 100,000-event CSV is stored in this project under `data/`.

## Project structure

```text
Siguria Kibernetike/
├── Dataset/                         # Original RBA dataset, docs, license, images
│   ├── rba-dataset.csv              # Large original source; do not duplicate
│   ├── README.md
│   ├── RESULTS.md
│   ├── LICENSE
│   └── images/
└── Banking-Mini-SOC/
    ├── data/
    │   └── banking_dataset_candidate.csv
    ├── database/
    │   └── banking_soc.db
    ├── src/
    │   ├── __init__.py
    │   ├── validate_dataset.py
    │   ├── create_database.py
    │   ├── verify_database.py
    │   ├── detection.py
    │   ├── alerts.py
    │   └── dashboard_data.py
    ├── tests/
    │   ├── test_detection.py
    │   └── test_alerts.py
    ├── results/
    │   ├── alerts.csv
    │   └── triage.csv
    ├── app.py
    ├── analyze_logs.py
    ├── reports/
    │   ├── triage_analysis.md
    │   └── incident_analysis.md
    ├── README.md
    ├── requirements.txt
    └── .gitignore
```

## Current implementation status

- A validated subset of 100,000 authentication events is present in `data/`.
- The existing SQLite database is present in `database/` and retains the established schema and imported records.
- `src/detection.py` applies the validated R1, R2, and R3 sliding-window rules to authentication events in chronological order.
- `src/alerts.py` turns detections into reproducibly identified alerts, stores alerts and event evidence in SQLite, and exports CSV.
- `analyze_logs.py` runs detection, persists alerts idempotently, exports the full alert set, and prints counts by rule and severity.
- The current validated dataset produces 855 alerts (R1: 494 MEDIUM; R2: 76 LOW; R3: 285 HIGH).
- Automated unit tests cover the detection rules and alert generation/persistence.
- The triage and incident-analysis phase includes five evidence-linked proposed assessments in `results/triage.csv`, `reports/triage_analysis.md`, and `reports/incident_analysis.md`. Classifications are analyst hypotheses for review, not confirmed incidents.
- `app.py` provides five views: Overview, Authentication Logs, Security Alerts, Triage, and Incident Response. `src/dashboard_data.py` reads dashboard data from SQLite in read-only mode.
- Dashboard KPI values reflect the current database: 100,000 authentication events, 855 alerts, and 501 unique source IPs flagged in alert records.
- The application is an offline historical analyst workspace; it does not perform live monitoring or execute incident-response actions.

## Setup

Use a project-specific virtual environment; do not install dependencies globally.

```powershell
cd Banking-Mini-SOC
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Run the dashboard, analysis, and tests

Run these from the project root. Script paths are resolved from each script's location, so the working directory does not affect input/database file resolution.

```powershell
streamlit run app.py
```

The dashboard connects to `database/banking_soc.db` using read-only SQLite access. Filters apply to complete result sets; downloads export every matching row, not just the current table page. Alert evidence downloads include linked authentication event details. The dashboard does not update alert status or modify source records.

Run the detection/alert pipeline and unit tests with:

```powershell
python analyze_logs.py
python -m unittest discover -s tests -v
```

The analysis reads `database/banking_soc.db` and adds the `security_alerts` and `alert_evidence` tables without changing the authentication events. Re-running it against the same database is idempotent; the CSV at `results/alerts.csv` is rewritten from the complete persisted alert set on each run. The database and CSV locations are resolved relative to the project source paths rather than the shell's working directory.

The analysis prints total processed authentication events, alert totals by detection rule and severity, and the number of alerts newly inserted during that run. Existing dataset/database checks remain available:

```powershell
python src\validate_dataset.py
python src\verify_database.py
```

The database creation script is intended for an initial import only. It reads `data/banking_dataset_candidate.csv` and writes to `database/banking_soc.db`; it uses the established schema and ignores duplicate `source_row` values. The database already exists, so do not run the importer unless rebuilding or adding missing records is intentional:

```powershell
python src\create_database.py
```

The source RBA data is synthesized/artificial. Its values are not suitable as real bank data or for a production intrusion-detection system. Treat the banking and e-Banking mapping strictly as a simulated educational context.
