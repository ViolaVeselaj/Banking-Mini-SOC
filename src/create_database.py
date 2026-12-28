import sqlite3
import pandas as pd
import json
from pathlib import Path

# Leximi i dataset-it
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "banking_dataset_candidate.csv"
DATABASE_PATH = PROJECT_ROOT / "database" / "banking_soc.db"
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
df = pd.read_csv(DATASET_PATH, dtype=str)

# Krijimi i databazes
conn = sqlite3.connect(DATABASE_PATH)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS authentication_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_row INTEGER NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    country TEXT,
    device_type TEXT,
    is_attack_ip INTEGER,
    is_account_takeover INTEGER,
    raw_message TEXT
)
""")

# Standardizimi dhe importimi
records = []

for row in df.to_dict("records"):

    event_type = {
        "true": "SUCCESS_LOGIN",
        "false": "FAILED_LOGIN"
    }[row["Login Successful"].lower()]

    records.append((
        int(row["index"]),
        row["Login Timestamp"],
        row["IP Address"],
        row["User ID"],
        event_type,
        row["Country"],
        row["Device Type"],
        int(row["Is Attack IP"].lower() == "true"),
        int(row["Is Account Takeover"].lower() == "true"),
        json.dumps(row)
    ))

cursor.executemany("""
INSERT INTO authentication_events (
    source_row,
    timestamp,
    source_ip,
    username,
    event_type,
    country,
    device_type,
    is_attack_ip,
    is_account_takeover,
    raw_message
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_row) DO NOTHING
""", records)

conn.commit()

# Verifikimi
cursor.execute("""
SELECT event_type, COUNT(*)
FROM authentication_events
GROUP BY event_type
""")

print("Database created successfully!")

for event_type, count in cursor.fetchall():
    print(event_type, count)

conn.close()