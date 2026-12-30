import json
import sqlite3
from pathlib import Path


# Locate the SentinelAI project folder
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Define the database file location
DATABASE_FILE = PROJECT_ROOT / "database" / "sentinelai.db"


def get_connection():

    # Connect to the SQLite database
    connection = sqlite3.connect(DATABASE_FILE)

    # Return database connection
    return connection

def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT UNIQUE,
            detected_at TEXT,
            source_ip TEXT,
            username TEXT,
            threat_type TEXT,
            severity TEXT,
            details TEXT
        )
    """)

    # Check whether the fingerprint column already exists
    cursor.execute("PRAGMA table_info(alerts)")
    columns = [column[1] for column in cursor.fetchall()]

    # Add the column if it does not exist
    if "fingerprint" not in columns:
        cursor.execute("""
            ALTER TABLE alerts
            ADD COLUMN fingerprint TEXT
        """)
    
    # Add alert status if it does not exist
    if "status" not in columns:
        cursor.execute("""
            ALTER TABLE alerts
            ADD COLUMN status TEXT NOT NULL DEFAULT 'New'
       """)

    # Prevent duplicate fingerprints
    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_fingerprint
        ON alerts(fingerprint)
    """)

    connection.commit()
    connection.close()

def save_alert(alert):
    connection = get_connection()
    cursor = connection.cursor()

    details_json = json.dumps(alert.get("details", {}))

    try:
        cursor.execute("""
            INSERT OR IGNORE INTO alerts (
                alert_id,
                detected_at,
                source_ip,
                username,
                threat_type,
                severity,
                details,
                fingerprint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.get("alert_id"),
            alert.get("detected_at"),
            alert.get("source_ip"),
            alert.get("username"),
            alert.get("threat_type"),
            alert.get("severity"),
            details_json,
            alert.get("fingerprint")
        ))

        connection.commit()

    finally:
        connection.close()
        
def get_all_alerts():

    # Open database connection
    connection = get_connection()

    # Retrieve alerts from newest to oldest
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            alert_id,
            detected_at,
            source_ip,
            username,
            threat_type,
            severity,
            details,
            status
        FROM alerts
        ORDER BY id DESC
    """)

    rows = cursor.fetchall()

    # Close database connection
    connection.close()

    # Convert database rows into dictionaries
    alerts = []

    for row in rows:

        alert = {
            "alert_id": row[0],
            "detected_at": row[1],
            "source_ip": row[2],
            "username": row[3],
            "threat_type": row[4],
            "severity": row[5],
            "details": json.loads(row[6]),
            "status": row[7]
        }

        alerts.append(alert)
    return alerts
    
def update_alert_status(alert_id, status):

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            UPDATE alerts
            SET status = ?
            WHERE alert_id = ?
        """, (status, alert_id))

        connection.commit()

        return cursor.rowcount > 0

    finally:
        connection.close()
    
    return alerts
