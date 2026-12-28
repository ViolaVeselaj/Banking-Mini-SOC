import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATABASE_PATH = PROJECT_ROOT / "database" / "banking_soc.db"

conn = sqlite3.connect(DATABASE_PATH)
cursor = conn.cursor()

# Statistikat e databazes
cursor.execute("""
SELECT
    COUNT(*),
    COUNT(DISTINCT username),
    COUNT(DISTINCT source_ip)
FROM authentication_events
""")

total, users, ips = cursor.fetchone()

print("Total events:", total)
print("Unique users:", users)
print("Unique IPs:", ips)

# Verifikimi i rregulles R1 me SQL
cursor.execute("""
WITH failed_events AS (
    SELECT
        source_ip,
        COUNT(*) OVER (
            PARTITION BY source_ip
            ORDER BY CAST(
                ROUND(unixepoch(timestamp, 'subsec') * 1000)
                AS INTEGER
            )
            RANGE BETWEEN 300000 PRECEDING AND CURRENT ROW
        ) AS failed_count
    FROM authentication_events
    WHERE event_type = 'FAILED_LOGIN'
)
SELECT COUNT(DISTINCT source_ip)
FROM failed_events
WHERE failed_count >= 5
""")

print("R1 - Suspicious IPs (SQL):", cursor.fetchone()[0])

conn.close()