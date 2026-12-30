
from database.db import save_alert, get_connection


# Create a sample security alert
test_alert = {
    "alert_id": "TEST-001",
    "detected_at": "2026-12-23 20:00:00",
    "source_ip": "192.0.2.100",
    "username": "test_user",
    "threat_type": "Brute Force",
    "severity": "HIGH",
    "details": {
        "failed_attempts": 5,
        "time_window": "5 minutes"
    }
}

# Save the sample alert
save_alert(test_alert)

# Verify that it was stored
connection = get_connection()
cursor = connection.cursor()

cursor.execute(
    "SELECT alert_id, source_ip, threat_type, severity FROM alerts WHERE alert_id = ?",
    ("TEST-001",)
)

result = cursor.fetchone()

print("\n===== DATABASE TEST =====")

if result:
    print("Alert successfully stored!")
    print("Alert details:", result)
else:
    print("Alert storage failed.")

# Remove the test record
cursor.execute(
    "DELETE FROM alerts WHERE alert_id = ?",
    ("TEST-001",)
)

connection.commit()
connection.close()

print("Test record cleaned up.")
