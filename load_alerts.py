"""Mizpah Step 6: load sample security alerts and ask Claude about one."""
from pathlib import Path
 
import anthropic
import pandas as pd
from dotenv import load_dotenv
 
CSV_PATH = Path("samples/sample_alerts.csv")
REQUIRED = ["alert_id", "timestamp", "alert_name", "severity",
            "src_ip", "dest_host", "user", "details"]
 
 
def load_alerts(path=CSV_PATH):
    """Read the CSV, check the columns, clean it up, sort by time."""
    df = pd.read_csv(path)
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise ValueError(f"CSV is missing columns: {missing}")
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["severity"] = df["severity"].str.strip().str.lower()
    return df.sort_values("timestamp").reset_index(drop=True)
 
 
def summarize(alert):
    """Ask Claude for a plain-English explanation of one alert."""
    load_dotenv()
    client = anthropic.Anthropic()
    text = "\n".join(f"{col}: {alert[col]}" for col in REQUIRED)
    response = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=200,
        messages=[{
            "role": "user",
            "content": "Explain this security alert in two plain-English "
                       "sentences for a non-technical manager:\n\n" + text,
        }],
    )
    return response.content[0].text
 
 
if __name__ == "__main__":
    alerts = load_alerts()
    print(f"Loaded {len(alerts)} alerts from {CSV_PATH}\n")
 
    print("Alerts by severity:")
    print(alerts["severity"].value_counts().to_string())
 
    hot = alerts[alerts["severity"].isin(["critical", "high"])]
    print(f"\nCritical/high alerts ({len(hot)}):")
    for _, a in hot.iterrows():
        print(f"  {a['alert_id']} | {a['timestamp']:%b %d %H:%M} | "
              f"{a['alert_name']} | {a['src_ip']} -> {a['dest_host']}")
 
    first = hot.iloc[0]
    print(f"\nClaude's explanation of {first['alert_id']}:")
    print(summarize(first))
