from database.db import initialize_database, save_alert
from pathlib import Path
import pandas as pd

from detection.rules import ( detect_brute_force, detect_password_spraying, detect_suspicious_success )


# Find the main SentinelAI project folder
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Locate our sample security logs
LOG_FILE = PROJECT_ROOT / "dataset" / "sample_logs.csv"


def analyze_logs():

    # Check whether the CSV file exists
    if not LOG_FILE.exists():
        raise FileNotFoundError(f"Log file not found: {LOG_FILE}")

    # Read the CSV file
    logs = pd.read_csv(LOG_FILE)

    # Check required columns
    required_columns = {
        "timestamp",
        "source_ip",
        "username",
        "event_type",
        "status"
    }

    missing_columns = required_columns - set(logs.columns)

    if missing_columns:
        raise ValueError(f"Missing columns: {missing_columns}")

    # Run our brute-force detection rule
    alerts = detect_brute_force(logs)
    spraying_alerts=detect_password_spraying(logs)
    alerts.extend(spraying_alerts)
    success_alerts = detect_suspicious_success(logs)
    alerts.extend(success_alerts)

    # Initialize the database
    initialize_database()

    # Save every detected alert
    for alert in alerts:
        save_alert(alert)

    return alerts


# Run the analyzer directly
if __name__ == "__main__":

    print("\n===== SENTINELAI THREAT ANALYZER =====\n")

    alerts = analyze_logs()

    if not alerts:
        print("No suspicious activity detected.")

    else:
        for alert in alerts:

            print(f"Alert ID: {alert['alert_id']}")
            print(f"Detected At: {alert['detected_at']}")
            print(f"IP Address: {alert['source_ip']}")

            if alert.get("username"):
                print(f"Username: {alert['username']}")

            print(f"Severity: {alert['severity']}")
            print(f"Threat: {alert['threat_type']}")
            print("Details:")
            for key, value in alert["details"].items():
                formatted_key = key.replace("_", " ").title()
                print(f"  {formatted_key}: {value}")
            print("-" * 50)