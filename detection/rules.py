
import pandas as pd
from detection.alert_manager import create_alert

#detect brute force attacks 
def detect_brute_force(logs):

    # Convert timestamps into proper datetime values
    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"],
        errors="coerce"
    )

    # Keep only failed login events
    failed_logs = logs[
        (logs["status"] == "failed") &
        (logs["event_type"] == "login")
    ].copy()

    # Remove records with invalid timestamps
    failed_logs = failed_logs.dropna(subset=["timestamp"])

    alerts = []

    # Analyze each IP address separately
    for ip, ip_logs in failed_logs.groupby("source_ip"):

        # Sort events by timestamp
        ip_logs = ip_logs.sort_values("timestamp")

        # Calculate the maximum failed attempts in any 5-minute window
        rolling_counts = (
           ip_logs
           .set_index("timestamp")
           .rolling("5min")["status"]
           .count()
        )

        max_attempts = rolling_counts.max()

        event_window = rolling_counts.idxmax().isoformat()

        max_attempts = int(max_attempts)

        # Classify threat severity
        if max_attempts >= 4:
            severity = "HIGH"
        elif max_attempts >= 2:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Generate an alert
        if max_attempts >= 2:
            alerts.append(
                create_alert(
                   source_ip=ip,
                   threat_type="Brute Force Attempt",
                   severity=severity,
                   details={
                       "failed_attempts": max_attempts,
                       "time_window": "5 minutes"
                    },
                    event_window=event_window
                )
            ) 
    return alerts
 
 #detect password spraying
def detect_password_spraying(logs):

    # Convert timestamps
    logs = logs.copy()
    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"],
        errors="coerce"
    )

    # Keep failed login events
    failed_logs = logs[
        (logs["status"] == "failed") &
        (logs["event_type"] == "login")
    ].dropna(subset=["timestamp"])

    alerts = []

    # Analyze each IP address
    for ip, ip_logs in failed_logs.groupby("source_ip"):

        ip_logs = ip_logs.sort_values("timestamp")

        max_users = 0
        event_window = None

        # Check every event as the end of a 5-minute window
        for current_time in ip_logs["timestamp"]:

            window_start = current_time - pd.Timedelta(minutes=5)

            window_logs = ip_logs[
                (ip_logs["timestamp"] > window_start) &
                (ip_logs["timestamp"] <= current_time)
            ]

            unique_users = window_logs["username"].nunique()

            if unique_users > max_users:
                max_users = unique_users
                event_window = current_time.isoformat()
        
        # Detect password spraying
        if max_users >= 3:
            alerts.append(
                create_alert(
                    source_ip=ip,
                    threat_type="Possible Password Spraying",
                 severity="HIGH",
                details={
                    "targeted_accounts": int(max_users),
                    "time_window": "5 minutes"
               },
               event_window=event_window
           )
       )
    return alerts

#suspicious successful login 
def detect_suspicious_success(logs):

    logs = logs.copy()

    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"],
        errors="coerce"
    )

    # Keep valid login events
    login_logs = logs[
        (logs["event_type"] == "login") &
        (logs["status"].isin(["failed", "success"]))
    ].dropna(subset=["timestamp"])

    alerts = []

    # Examine each successful login
    successful_logins = login_logs[
        login_logs["status"] == "success"
    ]

    for _, success in successful_logins.iterrows():

        ip = success["source_ip"]
        username = success["username"]
        success_time = success["timestamp"]

        # Find previous failures for the same IP and account
        previous_failures = login_logs[
            (login_logs["source_ip"] == ip) &
            (login_logs["username"] == username) &
            (login_logs["status"] == "failed") &
            (login_logs["timestamp"] > success_time - pd.Timedelta(minutes=5)) &
            (login_logs["timestamp"] < success_time)
        ]

        if len(previous_failures) >= 3:
           alerts.append(
               create_alert(
                  source_ip=ip,
                  username=username,
                  threat_type="Possible Account Compromise",
                  severity="HIGH",
                  details={
                      "failed_attempts": len(previous_failures),
                      "time_window": "5 minutes"
                    },
                    event_window=success_time.isoformat()
               )
           )
    return alerts

