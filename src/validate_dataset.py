import pandas as pd
from collections import defaultdict, deque
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "banking_dataset_candidate.csv"

df = pd.read_csv(DATASET_PATH, dtype=str)

df["Login Timestamp"] = pd.to_datetime(
    df["Login Timestamp"], errors="coerce", format="mixed"
)

df = df.dropna(subset=[
    "Login Timestamp", "IP Address",
    "User ID", "Login Successful"
])

df = df.sort_values("Login Timestamp", kind="stable")

ip_5min = defaultdict(deque)
ip_10min = defaultdict(deque)
user_10min = defaultdict(deque)

r1 = set()
r2 = set()
r3 = 0

five_minutes = pd.Timedelta(minutes=5)
ten_minutes = pd.Timedelta(minutes=10)

def clean_window(queue, timestamp, window):
    while queue and timestamp - queue[0][0] > window:
        queue.popleft()

for t, ip, user, status in df[[
    "Login Timestamp",
    "IP Address",
    "User ID",
    "Login Successful"
]].itertuples(index=False, name=None):

    clean_window(ip_5min[ip], t, five_minutes)
    clean_window(ip_10min[ip], t, ten_minutes)
    clean_window(user_10min[user], t, ten_minutes)

    if status.lower() == "false":
        ip_5min[ip].append((t, user))
        ip_10min[ip].append((t, user))
        user_10min[user].append((t, ip))

        if len(ip_5min[ip]) >= 5:
            r1.add(ip)

        if len({u for _, u in ip_5min[ip]}) >= 3:
            r2.add(ip)

    elif status.lower() == "true":
        if len(ip_10min[ip]) >= 5 or len(user_10min[user]) >= 5:
            r3 += 1

print("R1 - Suspicious IPs:", len(r1))
print("R2 - Multiple account IPs:", len(r2))
print("R3 - Suspicious successful logins:", r3)